require "uri"
require "public_suffix"
require "ipaddr"

module Authentication
  extend ActiveSupport::Concern

  included do
    before_action :require_authentication
    helper_method :authenticated?
  end

  class_methods do
    def allow_unauthenticated_access(**options)
      skip_before_action :require_authentication, **options
    end
  end

  # Names Clinch's own session, on Clinch's own host. It was called session_id,
  # a name any app under the parent domain might set there for all of its
  # siblings, Clinch included: a browser then sent both, and Clinch could read
  # the wrong one, leaving someone who had just signed in signed out, or signed
  # in as whoever planted it. See session_cookie_name.
  SESSION_COOKIE = "clinch_session_id".freeze
  LEGACY_SESSION_COOKIE = :session_id

  # The cookie /api/verify reads, one per host behind ForwardAuth. Each is set
  # by /api/verify on that host alone, and names its host as well as the
  # session, so an app that copies its own can't use it at another (ADR 0009).
  FORWARD_AUTH_APP_COOKIE = "clinch_app_session".freeze

  # Earlier versions put one forward-auth cookie on the parent domain, where
  # every app received it. It is no longer read, only deleted. Browsers drop
  # their copies within 30 days, the longest a session lasts, after which
  # the deletions can go.
  LEGACY_FORWARD_AUTH_COOKIE = :clinch_forward_auth

  # Set by /api/verify on an app's host as it sends the browser to sign in,
  # and passed to sign-in as fa_state. The one-time token sign-in sends the
  # browser back with is tied to it, and /api/verify exchanges the token only
  # for a browser presenting this cookie. So a token someone fetched for
  # their own session can't be redeemed in another person's browser, signing
  # them in to the app as the wrong user.
  FORWARD_AUTH_STATE_COOKIE = "clinch_app_signin".freeze
  FORWARD_AUTH_STATE_FORMAT = /\A[A-Za-z0-9_-]{32,64}\z/
  FORWARD_AUTH_STATE_LIFETIME = 10.minutes

  # Over HTTPS the cookie takes the __Host- prefix, so the browser refuses one
  # of that name from any host but this.
  def self.session_cookie_name
    secure_cookies? ? "__Host-#{SESSION_COOKIE}" : SESSION_COOKIE
  end

  def self.secure_cookies?
    Rails.env.production?
  end

  private

  def authenticated?
    resume_session
  end

  def require_authentication
    resume_session || request_authentication
  end

  def resume_session
    Current.session ||= find_session_by_cookie
  end

  def find_session_by_cookie
    session_id = cookies.signed[Authentication.session_cookie_name]
    Session.active.for_active_user.find_by(id: session_id) if session_id
  end

  # Signing in returns to the page that was asked for. Anything but a GET can't
  # be returned to, and a script's request isn't a page, so those return to the
  # page they came from. A script is told in JSON: it would follow a redirect
  # and try to read the sign-in page as its answer.
  def request_authentication
    return_to = (request.get? && !json_request?) ? request.url : local_referer_path
    session[:return_to_after_authenticating] = return_to

    if json_request?
      render json: {error: "Your session has ended. Sign in to continue.", signin_url: signin_path}, status: :unauthorized
    else
      redirect_to signin_path
    end
  end

  def json_request?
    request.format&.json? || request.media_type == "application/json"
  end

  # Set by OidcController while an app wants a fresh sign-in from someone who
  # may already be signed in, and names the session that won't do. Signing in
  # starts another; until then this one goes on as it was.
  def reauthentication_requested?
    session[:reauthentication].present? && session[:reauthentication]["session_id"] == Current.session&.id
  end

  def after_authentication_url
    session.delete(:return_to_after_authenticating) || root_url
  end

  # Browsers enforce CSP form-action against every hop in a form's redirect
  # chain. With the default form-action 'self', a sign-in form that ends at an
  # app gets blocked on its last one, and the page just sits there. So add where
  # this sign-in is headed: an OAuth client's redirect_uri, by way of
  # /oauth/authorize, or an app behind forward auth, which was checked against
  # the apps Clinch protects before it was stored.
  #
  # The browser goes by the policy of the page it last loaded in full, and a
  # page Turbo swaps in doesn't change it. So forms that lead to a page calling
  # this one go without Turbo.
  def allow_destination_in_csp
    stored = session[:return_to_after_authenticating]
    return if stored.blank?

    uri = URI.parse(stored)
    if form_action_origin(uri) != request.base_url
      allow_form_action_for_redirect_uri(stored)
    elsif uri.path&.start_with?("/oauth/")
      allow_form_action_for_redirect_uri(Rack::Utils.parse_query(uri.query.to_s)["redirect_uri"])
    end
  rescue URI::InvalidURIError
    nil
  end

  # Append the origin of `redirect_uri` to *this response's* form-action directive.
  #
  # NOTE: `csp.form_action` (no args) is destructive — it deletes the directive
  # and returns its old value, so reading it twice yields nil, and appending to
  # that nil raises. Mutate the underlying `directives` hash (a public reader of
  # the real values) instead. Getting this wrong drops form-action from the
  # response entirely, which is the opposite of what the caller intended.
  #
  # NOTE: `request.content_security_policy` hands back the *application-wide*
  # policy object, shared by every request this process serves. Appending to it
  # in place would pin the host into every later response — one visit to
  # /oauth/authorize widening form-action on every other user's sign-in page for
  # the life of the worker, accumulating a new entry per distinct host seen. The
  # authorize endpoint is reachable unauthenticated and, with Dynamic Client
  # Registration enabled, the host is attacker-chosen. So swap in a per-request
  # copy first: ContentSecurityPolicy#initialize_copy deep-dups the directives,
  # making the copy independent of the global.
  def allow_form_action_for_redirect_uri(redirect_uri)
    return if redirect_uri.blank?

    origin = form_action_origin(URI.parse(redirect_uri))
    return if origin.blank?

    csp = request.content_security_policy
    return unless csp

    csp = csp.dup
    request.content_security_policy = csp

    form_action = (csp.directives["form-action"] ||= ["'self'"])
    form_action << origin unless form_action.include?(origin)
  rescue URI::InvalidURIError
    nil
  end

  # The CSP host-source for a redirect URI. URI::HTTP#origin gives scheme, host
  # and — only when it isn't the scheme's default — port, which is exactly the
  # host-source grammar. Keeping the scheme and port matters: RFC 8252 loopback
  # redirects (http://127.0.0.1:PORT/…) are accepted at registration, and https
  # on a non-default port is equally valid, so a bare "https://#{host}" would
  # match neither and block the redirect this exists to permit. Non-HTTP schemes
  # (native app callbacks) have no host and are skipped, as they were before.
  def form_action_origin(uri)
    return nil unless uri.is_a?(URI::HTTP)
    return nil if uri.host.blank?

    uri.origin
  end

  # with says what the user proved who they are with, for the audit log.
  def start_new_session_for(user, with:, acr: "1", remember_me: false)
    # The session this one replaces in the browser. Its cookie is about to be
    # overwritten, but apps' cookies name it too, and would outlive signing out.
    replaced = find_session_by_cookie

    user.update!(last_sign_in_at: Time.current)
    user.sessions.create!(user_agent: request.user_agent, ip_address: request.remote_ip, acr: acr, remember_me: remember_me).tap do |session|
      Current.session = session
      note_authentication
      write_session_cookies(session)
      replaced&.destroy
      clear_pending_sign_in
      audit "signed in", with: with

      # Create a one-time token for immediate forward auth after authentication
      # This solves the race condition where browser hasn't processed cookie yet
      create_forward_auth_token(session)
    end
  end

  # Any sign-in finishes whatever was half done, however it was started. A
  # pending second factor left behind marks the password as accepted, which
  # would let a later touch-only passkey sign-in skip user verification, and
  # tells someone who has signed in another way that their session expired.
  def clear_pending_sign_in
    %i[pending_totp_user_id pending_totp_started_at pending_webauthn_user_id pending_webauthn_started_at pending_remember_me]
      .each { |key| session.delete(key) }
  end

  def terminate_session
    audit "signed out" if Current.session
    Current.session&.destroy
    Current.session = nil
    delete_session_cookies
  end

  # The session cookie stays on the auth host. Apps behind ForwardAuth don't
  # receive it: each gets its own cookie from /api/verify instead.
  def write_session_cookies(session)
    # When "Remember me" is off, issue a browser-session cookie (no Expires)
    # so closing the browser signs the user out — especially important on
    # shared devices. The server Session#expires_at still enforces the
    # 24h / 30d window regardless.
    (session.remember_me ? cookies.signed.permanent : cookies.signed)[Authentication.session_cookie_name] =
      {value: session.id, httponly: true, same_site: :lax, secure: secure_cookies?, path: "/"}
    delete_cookies_of_earlier_versions
  end

  # Ending the session also ends every app's cookie, which names it. Those
  # cookies are on the apps' hosts, out of reach from here; /api/verify
  # deletes each one the next time its browser presents it.
  def delete_session_cookies
    # A __Host- cookie can only be deleted by a header that could have set it.
    cookies.delete(Authentication.session_cookie_name, path: "/", secure: secure_cookies?)
    delete_cookies_of_earlier_versions
  end

  # Earlier versions put the forward-auth cookie on the parent domain, and the
  # session cookie there or on this host under the name session_id. Neither is
  # read any more. A session_id is only deleted if Clinch signed it, because
  # another app may use the name for a cookie of its own on the parent domain,
  # and would be signed out by losing it.
  def delete_cookies_of_earlier_versions
    cookies.delete(LEGACY_FORWARD_AUTH_COOKIE, domain: parent_cookie_domain)
    return unless cookies.signed[LEGACY_SESSION_COOKIE]

    cookies.delete(LEGACY_SESSION_COOKIE)
    expire_parent_domain_session_cookie
  end

  def secure_cookies?
    Authentication.secure_cookies?
  end

  # Over HTTPS the app's cookie takes the __Host- prefix, so the browser
  # refuses a cookie of that name from anywhere but the host itself. Without
  # it another app under the same domain could set one for every sibling,
  # with Domain=.example.com, and sign the user in to an app as someone else.
  def forward_auth_app_cookie_name
    secure_cookies? ? "__Host-#{FORWARD_AUTH_APP_COOKIE}" : FORWARD_AUTH_APP_COOKIE
  end

  # The state cookie takes the prefix for the same reason: so that another
  # app under the domain can't give a browser one whose value it knows.
  def forward_auth_state_cookie_name
    secure_cookies? ? "__Host-#{FORWARD_AUTH_STATE_COOKIE}" : FORWARD_AUTH_STATE_COOKIE
  end

  def forward_auth_state?(value)
    value.is_a?(String) && value.match?(FORWARD_AUTH_STATE_FORMAT)
  end

  # A host as a forward-auth cookie or one-time token is bound to it: lower
  # case, without the port or an IPv6 literal's brackets. Browsers share a
  # host's cookies across its ports, so binding to a port would only send a
  # browser round between two apps on one host. `host` is as a Host header or
  # URI#host has it, so an IPv6 literal comes in brackets.
  def forward_auth_host(host)
    host = host.to_s.strip.downcase
    literal = host[/\A\[([0-9a-f:.]+)\](?::\d+)?\z/, 1]
    (literal || host.sub(/:\d+\z/, "")).presence
  end

  # Where earlier versions put the forward-auth cookie: this host's parent
  # domain, or this host alone (nil) when it has none, as with an IP address
  # or localhost.
  def parent_cookie_domain
    return @parent_cookie_domain if defined?(@parent_cookie_domain)
    @parent_cookie_domain = extract_root_domain(request.host)
  end

  # Earlier versions put the session cookie on the parent domain, and a browser
  # only removes a cookie when the deletion names the same domain. The jar
  # holds one header per cookie name, already taken by the host-only cookie, so
  # this deletion goes on the response directly. Its path has to match the
  # cookie's; left out, the browser would use the request's directory.
  def expire_parent_domain_session_cookie
    return unless parent_cookie_domain
    response.delete_cookie(LEGACY_SESSION_COOKIE.to_s, domain: parent_cookie_domain, path: "/")
  end

  # An administrator can require 2FA of someone who hasn't enrolled yet. They
  # can't have a session until they have, so the step that proved their
  # password (signing in, or accepting an invitation) leaves their id here
  # instead, and TotpController lets them enrol on the strength of it. Longer
  # than a half-finished sign-in: they may have to install an authenticator.
  PENDING_TOTP_SETUP_TTL = 15.minutes

  def begin_required_totp_setup(user)
    session[:pending_totp_setup_user_id] = user.id
    session[:pending_totp_setup_started_at] = Time.current.to_i
  end

  def pending_totp_setup_user
    started_at = session[:pending_totp_setup_started_at]
    return unless started_at.present? && Time.at(started_at.to_i) > PENDING_TOTP_SETUP_TTL.ago

    User.active.find_by(id: session[:pending_totp_setup_user_id])
  end

  def clear_pending_totp_setup
    session.delete(:pending_totp_setup_user_id)
    session.delete(:pending_totp_setup_started_at)
    session.delete(:totp_setup_completed_by)
  end

  # Extract the root domain that earlier versions' cookies were set on, so
  # that they can be deleted there (a browser only removes a cookie when the
  # deletion names the same domain).
  #
  # CRITICAL: Returns nil for IP addresses (IPv4 and IPv6) and localhost - this is intentional!
  # When accessing services by IP, there are no subdomains to share cookies with,
  # and setting a domain cookie would break authentication.
  #
  # Uses the Public Suffix List (industry standard maintained by Mozilla) to
  # correctly handle complex domain patterns like co.uk, com.au, appspot.com, etc.
  #
  # Examples:
  # - app.example.com -> .example.com (enables cross-subdomain SSO)
  # - api.example.co.uk -> .example.co.uk (handles complex TLDs)
  # - myapp.appspot.com -> .myapp.appspot.com (handles platform domains)
  # - localhost -> nil (local development, no domain cookie)
  # - 192.168.1.1 -> nil (IP access, no domain cookie - prevents SSO breakage)
  #
  # @param host [String] The request host (may include port)
  # @return [String, nil] Root domain with leading dot for cookies, or nil for no domain setting
  def extract_root_domain(host)
    return nil if host.blank? || host.match?(/^(localhost|127\.0\.0\.1|::1)$/)

    # Strip port number for domain parsing
    host_without_port = host.split(":").first

    # Check if it's an IP address (IPv4 or IPv6) - if so, don't set domain cookie
    begin
      return nil if IPAddr.new(host_without_port)
    rescue
      false
    end

    # Use Public Suffix List for accurate domain parsing
    domain = PublicSuffix.parse(host_without_port)
    ".#{domain.domain}"
  rescue PublicSuffix::DomainInvalid
    # Fallback for invalid domains or IPs
    nil
  end

  # Signing in on the way to an app behind ForwardAuth: send the browser back
  # with a one-time token, which /api/verify exchanges for the app's cookie.
  def create_forward_auth_token(session_obj)
    state = session.delete(:forward_auth_state)
    return_to = session[:return_to_after_authenticating]
    return if return_to.blank?

    session[:return_to_after_authenticating] = with_forward_auth_token(return_to, session_obj, state)
  end

  # The fa_state /api/verify sent the browser to sign in with, kept through
  # the password, second-factor and passkey steps for the token at the end.
  def remember_forward_auth_state(state)
    if forward_auth_state?(state)
      session[:forward_auth_state] = state
    else
      session.delete(:forward_auth_state)
    end
  end

  # `url` with a one-time fa_token added, when it is on a host that an
  # active ForwardAuth app covers; otherwise `url` unchanged.
  #
  # /api/verify exchanges the token for a cookie that lasts as long as the
  # session, so it is bound to the destination host and lives 60 seconds:
  # anyone who sees it (Referer leaks, access logs, JS monitors) can't redeem
  # it for a different application. It is also tied to `state`, the value
  # /api/verify gave the browser a cookie of on that host before sending it
  # to sign in. With no state there is no token: the browser goes back
  # without one, and /api/verify sends it round again with a state.
  def with_forward_auth_token(url, session_obj, state)
    uri = URI.parse(url)

    # Path-only URLs, and Clinch's own pages (/oauth/authorize among them),
    # read Clinch's session cookie and need no token. Anything else that a
    # ForwardAuth app covers needs one, whatever its path, including an app
    # on Clinch's host at another port.
    bound_host = forward_auth_host(uri.host)
    return url if bound_host.blank?
    return url if bound_host == forward_auth_host(request.host) && uri.port == request.port
    return url unless Application.forward_auth.active.any? { |app| app.matches_domain?(uri.host) }
    return url unless forward_auth_state?(state)

    token = SecureRandom.urlsafe_base64(32)
    Rails.cache.write(
      "forward_auth_token:#{token}",
      {session_id: session_obj.id, host: bound_host, state: state},
      expires_in: 60.seconds
    )

    # Appended as it is, and the rest of the query left as it was, so that the
    # URL /api/verify sends the browser on to, without the token, is the one
    # it set out for.
    pairs = uri.query.to_s.split("&").reject { |pair| pair.empty? || pair.split("=", 2).first == "fa_token" }
    uri.query = (pairs << "fa_token=#{token}").join("&")
    uri.to_s
  end
end
