module Api
  class ForwardAuthController < ApplicationController
    allow_unauthenticated_access
    skip_before_action :verify_authenticity_token

    before_action :check_forward_auth_rate_limit

    # Where RFC 9728 puts a resource's metadata, relative to its origin.
    PROTECTED_RESOURCE_PATH = "/.well-known/oauth-protected-resource"

    # GET /api/verify
    # Called by reverse proxies (Traefik, Caddy, nginx) to verify authentication and authorization.
    def verify
      bearer_result = authenticate_bearer_token
      return bearer_result if bearer_result

      # A browser arriving from sign-in carries a one-time token, exchanged
      # below for this host's cookie. Any other has the cookie, or nothing.
      token_session = redeem_forward_auth_token
      session_token = token_session&.token || app_cookie_session_token

      unless session_token
        return render_unauthorized("No session cookie")
      end

      # A session that has ended isn't counted as a failed attempt. Its token came
      # from a cookie Clinch signed, or a token Clinch issued, so it can't have
      # been guessed; and each app keeps its cookie after sign-out until it is
      # next presented, often by many requests at once.
      session = Session.includes(user: :groups).find_by_cookie_token(session_token)
      unless session
        delete_app_cookie
        return render_unauthorized("Invalid session")
      end

      if session.expired?
        session.destroy
        delete_app_cookie
        return render_unauthorized("Session expired")
      end

      # Debounce last_activity_at updates (at most once per minute)
      if session.last_activity_at.nil? || session.last_activity_at < 1.minute.ago
        session.update_column(:last_activity_at, Time.current)
      end

      user = session.user
      unless user.active?
        return render_unauthorized("User account is not active")
      end

      forwarded_host = request.headers["X-Forwarded-Host"] || request.headers["Host"]
      app = nil

      if forwarded_host.present?
        app = forward_auth_app_for(forwarded_host)

        if app
          unless app.active?
            Rails.logger.info "ForwardAuth: Access denied to #{forwarded_host} - application is inactive"
            return render_forbidden("No authentication rule configured for this domain")
          end

          unless app.user_allowed?(user)
            Rails.logger.info "ForwardAuth: User #{user.email_address} denied access to #{forwarded_host} by app #{app.domain_pattern}"
            return render_forbidden("You do not have permission to access this domain")
          end

          Rails.logger.info "ForwardAuth: User #{user.email_address} granted access to #{forwarded_host} by app #{app.domain_pattern} (policy: #{app.policy_for_user(user)})"
        else
          Rails.logger.info "ForwardAuth: Access denied to #{forwarded_host} - no authentication rule configured"
          return render_forbidden("No authentication rule configured for this domain")
        end
      else
        # Fail closed: with no host we cannot resolve an application or evaluate its
        # group policy. Emitting identity headers here would bypass all per-domain
        # access control, so reject instead.
        Rails.logger.info "ForwardAuth: Access denied - no host header present"
        return render_forbidden("No host header present")
      end

      # The token becomes a cookie for this host only after the check above,
      # so a user can't collect one for an app they may not use. The browser
      # is sent on to the same URL without the token, taking the cookie: the
      # proxy hands a redirect back to the browser whole, headers and all.
      if token_session
        write_app_cookie(session, forwarded_host)
        Rails.logger.info "ForwardAuth: one-time token exchanged for #{forwarded_host}'s cookie for user #{user.email_address}"
        if (location = url_without_forward_auth_token)
          return redirect_to location, allow_other_host: true, status: :found
        end
        Rails.logger.info "ForwardAuth: one-time token used for #{forwarded_host}, but X-Forwarded-Uri gave no path to send the browser on to"
      end

      # Reaching here implies a matching, active application was resolved above
      # (every other path returns forbidden), so headers are always scoped to it.
      headers = app.headers_for_user(user)
      headers.each { |key, value| response.headers[key] = value }
      Rails.logger.debug "ForwardAuth: Headers sent: #{headers.keys.join(", ")}" if headers.any?

      head :ok
    end

    # GET /.well-known/oauth-protected-resource
    # RFC 9728 Protected Resource Metadata for a forward-auth application that
    # accepts access tokens. The proxy sends this one path on the application's
    # own origin to clinch, past forward auth, so that an OAuth client turned
    # away with a 401 can find out where to log in and which resource to ask
    # for. The application itself serves nothing and knows nothing of it.
    def resource_metadata
      app, resource = protected_resource
      return head :not_found unless app

      render json: {
        resource: resource,
        authorization_servers: [OidcJwtService.issuer_url],
        scopes_supported: OidcScopes::SUPPORTED,
        bearer_methods_supported: ["header"],
        resource_name: app.name
      }
    end

    private

    def fa_cache
      Rails.application.config.forward_auth_cache
    end

    def cached_forward_auth_apps
      fa_cache.fetch("fa_apps", expires_in: 5.minutes) do
        Application.forward_auth.includes(:allowed_groups).to_a
      end
    end

    # The most specific rule governs a host, so a stricter grafana.example.com
    # isn't overridden by a broader *.example.com that happens to be older.
    # Every matching pattern spans the whole host, so the one that spells out
    # more of it literally leaves less to wildcards. Ties go to the oldest.
    def forward_auth_app_for(host)
      cached_forward_auth_apps
        .select { |app| app.matches_domain?(host) }
        .min_by { |app| [-app.domain_pattern.delete("*").length, app.id] }
    end

    RATE_LIMIT_MAX_FAILURES = 50
    RATE_LIMIT_WINDOW = 1.minute

    def check_forward_auth_rate_limit
      count = fa_cache.read("fa_fail:#{request.remote_ip}")
      return unless count && count >= RATE_LIMIT_MAX_FAILURES

      response.headers["Retry-After"] = "60"
      head :too_many_requests
    end

    # Only a credential that could have been guessed and didn't check out
    # counts: an unknown or expired API key or access token. Being signed out,
    # signed in without access to this app, or carrying a cookie whose session
    # has ended is ordinary traffic; counting it let one household's browsers
    # lock that address out of every app.
    #
    # increment sets the expiry only when it creates the counter, so the window
    # is fixed from the first failure rather than extended by each one.
    def count_failed_attempt
      fa_cache.increment("fa_fail:#{request.remote_ip}", 1, expires_in: RATE_LIMIT_WINDOW)
    end

    # A bearer credential is either a clk_ API key, made for one forward-auth
    # application, or an OAuth access token minted for this host (ADR 0008).
    def authenticate_bearer_token
      auth_header = request.headers["Authorization"]
      return nil unless auth_header&.start_with?("Bearer ")

      token = auth_header.delete_prefix("Bearer ").strip
      if token.blank?
        count_failed_attempt
        return render_bearer_error("Missing token", error: "invalid_request")
      end

      api_key_shaped = token.start_with?(ApiKey::TOKEN_PREFIX)

      api_key = ApiKey.find_by_token(token) if api_key_shaped
      return authenticate_api_key(api_key) if api_key

      access_token = OidcAccessToken.find_by_presented_token(token)
      return authenticate_access_token(access_token) if access_token

      count_failed_attempt
      render_bearer_error(api_key_shaped ? "Invalid or expired API key" : "Invalid or expired token")
    end

    def authenticate_api_key(api_key)
      unless api_key.active?
        count_failed_attempt
        return render_bearer_error("Invalid or expired API key")
      end

      user = api_key.user
      return render_bearer_error("User account is not active") unless user.active?

      forwarded_host = request.headers["X-Forwarded-Host"] || request.headers["Host"]
      app = api_key.application

      # Fail closed, as the cookie path above already does. Checking the domain
      # only "if present" meant a proxy misconfiguration that dropped the header
      # still produced identity headers, with the per-domain binding skipped.
      if forwarded_host.blank?
        Rails.logger.info "ForwardAuth: API key '#{api_key.name}' denied - no host header present"
        return render_bearer_error("No host header present")
      end

      # The key's app has to be the rule that governs this host, not merely one
      # that matches it: a key for *.example.com must not open a stricter
      # grafana.example.com.
      unless forward_auth_app_for(forwarded_host) == app
        return render_bearer_error("API key not valid for this domain")
      end

      unless app.active?
        return render_bearer_error("Application is inactive")
      end

      # Re-check group membership at use-time. The ApiKey model only validates
      # access on creation, so a user removed from the app's allowed groups
      # afterwards must not keep access via an existing key. Only the groups
      # the key carries count, and only they are reported.
      groups = api_key.effective_groups
      unless app.user_allowed?(user, groups: groups)
        Rails.logger.info "ForwardAuth: API key '#{api_key.name}' denied - user #{user.email_address} lacks group access to #{app.domain_pattern}"
        return render_bearer_error("Access denied: insufficient group membership")
      end

      api_key.touch_last_used!

      headers = app.headers_for_user(user, groups: groups)
      headers.each { |key, value| response.headers[key] = value }

      Rails.logger.info "ForwardAuth: API key '#{api_key.name}' authenticated user #{user.email_address} for #{forwarded_host}"
      head :ok
    end

    # An OAuth access token, from the device flow or any other grant (ADR 0008).
    # Unlike an API key it was issued to an OIDC client, not to a forward-auth
    # application, so nothing on the token says which forward-auth application
    # it may open. That comes from its resource (RFC 8707), which must name
    # this host: without that, one token would pass every forward-auth
    # application its user can reach.
    def authenticate_access_token(access_token)
      client = access_token.application
      user = access_token.user

      # The token itself, judged as introspection judges it: live, its client
      # and user still active, the user still allowed on the client, and the
      # consent behind it not withdrawn.
      unless access_token.active? && client.user_allowed?(user) &&
          OidcUserConsent.exists?(user: user, application: client)
        count_failed_attempt
        return render_bearer_error("Invalid or expired token")
      end

      forwarded_host = request.headers["X-Forwarded-Host"] || request.headers["Host"]
      if forwarded_host.blank?
        Rails.logger.info "ForwardAuth: access token from client #{client.name} denied - no host header present"
        return render_bearer_error("No host header present")
      end

      # Access is the forward-auth application's to decide, the one that
      # governs this host, not the client's that the token was issued to.
      app = forward_auth_app_for(forwarded_host)
      unless app&.active? && app.accept_access_tokens?
        return render_bearer_error("Access tokens are not accepted for this domain")
      end

      unless resource_names_host?(access_token.resource, forwarded_host)
        Rails.logger.info "ForwardAuth: access token from client #{client.name} denied - resource #{access_token.resource.inspect} is not #{forwarded_host}"
        return render_bearer_error("Token not valid for this domain")
      end

      unless app.user_allowed?(user)
        Rails.logger.info "ForwardAuth: access token denied - user #{user.email_address} lacks group access to #{app.domain_pattern}"
        return render json: {error: "You do not have permission to access this domain"}, status: :forbidden
      end

      # The token's scopes decide what it may say about its user, as they do at
      # userinfo and introspection: no email scope, no user or email header.
      headers = app.headers_for_user(user, scopes: access_token.scope.to_s.split)
      headers.each { |key, value| response.headers[key] = value }

      Rails.logger.info "ForwardAuth: access token from client #{client.name} authenticated user #{user.email_address} for #{forwarded_host}"
      head :ok
    end

    # True when a token's resource is the origin of the host being reached:
    # https://tuber.example.com for tuber.example.com, or
    # http://tuber.internal:8080 for tuber.internal:8080. Forward-auth rules
    # are per host, so a resource with a path, query or credentials names
    # something narrower than a host and is refused.
    def resource_names_host?(resource, host)
      return false if resource.blank?

      uri = URI.parse(resource)
      return false unless uri.is_a?(URI::HTTP) && uri.host.present?
      return false unless uri.path.blank? || uri.path == "/"
      return false if uri.query || uri.userinfo

      name, port = split_host_port(host)
      return false unless uri.host.casecmp?(name)
      uri.port == (port || uri.default_port)
    rescue URI::InvalidURIError
      false
    end

    # "tuber.example.com:8443" → ["tuber.example.com", 8443];
    # "[::1]:8080" → ["[::1]", 8080]; no port → [host, nil].
    def split_host_port(host)
      if (match = host.match(/\A(.+):(\d+)\z/)) && !match[1].end_with?(":")
        [match[1], match[2].to_i]
      else
        [host, nil]
      end
    end

    def render_bearer_error(message, error: "invalid_token")
      response.headers["WWW-Authenticate"] = bearer_challenge(error: error, description: message)
      render json: {error: message}, status: :unauthorized
    end

    # RFC 6750 §3 challenge. resource_metadata (RFC 9728 §5.1) points an OAuth
    # client at the metadata for the host it tried to reach, from which it
    # finds clinch and logs in; it is sent only for an application that
    # accepts access tokens, since no other has a resource to log in to.
    def bearer_challenge(error: nil, description: nil)
      params = []
      params << %(error="#{error}") if error
      params << %(error_description="#{description}") if description
      if (resource = protected_resource&.last)
        params << %(resource_metadata="#{resource}#{PROTECTED_RESOURCE_PATH}")
      end
      params.empty? ? "Bearer" : "Bearer #{params.join(", ")}"
    end

    # The forward-auth application that governs the requested host and its
    # resource identifier, when that application accepts access tokens; nil
    # otherwise. The identifier is the origin the client reached, so it is
    # what the client must send as resource= to get a token that works here.
    def protected_resource
      host = forwarded_host_header.to_s.downcase
      # The host is quoted into a header and a JSON document, so take only a
      # plain host name or bracketed IP literal, with an optional port.
      return nil unless host.match?(PLAIN_HOST)

      app = forward_auth_app_for(host)
      return nil unless app&.active? && app.accept_access_tokens?

      scheme = forwarded_scheme
      name, port = split_host_port(host)
      default_port = (scheme == "https") ? 443 : 80
      authority = (port.nil? || port == default_port) ? name : "#{name}:#{port}"

      [app, "#{scheme}://#{authority}"]
    end

    # A browser asks for HTML when it navigates and can follow a redirect to
    # the sign-in page. Anything else (a CLI, a script, fetch() from a page)
    # would only receive that page as an error, so it gets a 401 instead.
    def browser_request?
      request.headers["Accept"].to_s.downcase.include?("text/html")
    end

    def forwarded_host_header
      request.headers["X-Forwarded-Host"] || request.headers["Host"]
    end

    # The path and query the browser asked the proxy for.
    def forwarded_uri
      request.headers["X-Forwarded-Uri"].to_s
    end

    def forwarded_scheme
      scheme = request.headers["X-Forwarded-Proto"].to_s.split(",").first.to_s.strip.downcase
      %w[http https].include?(scheme) ? scheme : "https"
    end

    # The one-time token sign-in sends the browser back with. Caddy's plain
    # `uri /api/verify` passes the app's query string on, so it arrives as a
    # parameter too; Traefik, and Caddy given a query of its own, put it only
    # in X-Forwarded-Uri.
    def presented_forward_auth_token
      query = forwarded_uri.split("?", 2)[1].to_s
      token = query.split("&").filter_map { |pair| pair.split("=", 2).then { |key, value| value if key == "fa_token" } }.first
      token ||= params[:fa_token]
      token if token.is_a?(String) && token.present?
    end

    # The session a one-time token stands for, using the token up. nil when
    # there is none, it was issued for another host, or this browser isn't
    # the one that was sent to sign in for it: it lacks the state cookie the
    # token is tied to. Those are left for their own browser and host to
    # redeem within the token's 60 seconds.
    def redeem_forward_auth_token
      token = presented_forward_auth_token
      return nil unless token

      cached = Rails.cache.read("forward_auth_token:#{token}")
      return nil unless cached.is_a?(Hash)

      request_host = forward_auth_host(forwarded_host_header)
      return nil if request_host.blank? || cached[:host] != request_host

      state = cookies[forward_auth_state_cookie_name]
      unless forward_auth_state?(state) && forward_auth_state?(cached[:state]) &&
          ActiveSupport::SecurityUtils.secure_compare(state, cached[:state])
        Rails.logger.info "ForwardAuth: one-time token for #{request_host} refused - this browser wasn't sent to sign in for it"
        return nil
      end

      session = Session.find_by(id: cached[:session_id])
      return nil unless session && !session.expired?

      Rails.cache.delete("forward_auth_token:#{token}")
      cookies.delete(forward_auth_state_cookie_name, path: "/", secure: secure_cookies?)
      session
    end

    # The state for a browser being sent to sign in from this host: the one
    # its cookie already holds, so that two tabs sent at once agree, or a new
    # one. The cookie is set, or its life renewed, either way.
    def forward_auth_signin_state
      state = cookies[forward_auth_state_cookie_name]
      state = SecureRandom.urlsafe_base64(32) unless forward_auth_state?(state)
      cookies[forward_auth_state_cookie_name] = {
        value: state, expires: FORWARD_AUTH_STATE_LIFETIME.from_now,
        httponly: true, same_site: :lax, secure: secure_cookies?, path: "/"
      }
      state
    end

    # The session named by this host's cookie, if the cookie was issued for
    # this host. One copied from another app names that app's host instead.
    def app_cookie_session_token
      value = cookies.signed[forward_auth_app_cookie_name]
      return nil unless value.is_a?(Hash)

      host = forward_auth_host(forwarded_host_header)
      return nil unless host && value["host"] == host

      value["session_token"]
    end

    # Set on the app's own host, with no Domain, so the browser sends it to
    # that host alone. Signed, so it can't be forged or made to name another
    # host; and as long-lived as the session, which still has the last word.
    def write_app_cookie(session, host)
      options = {
        value: {"session_token" => session.token, "host" => forward_auth_host(host)},
        httponly: true, same_site: :lax, secure: secure_cookies?, path: "/"
      }
      options[:expires] = session.expires_at if session.remember_me
      cookies.signed[forward_auth_app_cookie_name] = options
    end

    # A cookie whose session has ended is no use, and is deleted so the
    # browser stops presenting it. A __Host- cookie can only be deleted by a
    # header that would have been allowed to set it.
    def delete_app_cookie
      return unless cookies[forward_auth_app_cookie_name]
      cookies.delete(forward_auth_app_cookie_name, path: "/", secure: secure_cookies?)
    end

    # A plain host name or bracketed IP literal, with an optional port.
    PLAIN_HOST = /\A(?:[a-z0-9.-]+|\[[0-9a-f:.]+\])(?::\d+)?\z/

    # Where the browser was going, without the token. nil if the proxy didn't
    # say, or said something that isn't a path on a plain host name, in which
    # case the browser keeps the token in its address bar and the cookie may
    # not reach it.
    def url_without_forward_auth_token
      host = forwarded_host_header.to_s.downcase
      uri = forwarded_uri
      return nil unless host.match?(PLAIN_HOST)
      # Starting with "/" keeps it a path on that host: anything else could
      # turn the host into userinfo ("@evil.example").
      return nil unless uri.start_with?("/") && uri.match?(/\A[[:graph:]]+\z/)

      path, query = uri.split("?", 2)
      pairs = query.to_s.split("&").reject { |pair| pair.empty? || pair.split("=", 2).first == "fa_token" }
      "#{redirect_scheme}://#{host}#{path}#{"?#{pairs.join("&")}" if pairs.any?}"
    end

    # Over HTTPS (production), always https, as the URL sign-in sent the
    # browser back to was. X-Forwarded-Proto can say http when TLS ends in
    # front of the proxy, and over http the browser would withhold the
    # cookie, which is Secure, and be sent round again for ever.
    def redirect_scheme
      secure_cookies? ? "https" : forwarded_scheme
    end

    def render_unauthorized(reason = nil)
      Rails.logger.info "ForwardAuth: Unauthorized - #{reason}"
      response.headers["X-Auth-Reason"] = reason if reason.present?

      unless browser_request?
        response.headers["WWW-Authenticate"] = bearer_challenge
        return render json: {error: "Authentication required"}, status: :unauthorized
      end

      redirect_url = validate_redirect_url(params[:rd])
      base_url = sign_in_base_url

      original_host = request.headers["X-Forwarded-Host"]
      original_uri = request.headers["X-Forwarded-Uri"] || request.headers["X-Forwarded-Path"] || "/"

      # X-Forwarded-Host is attacker-influenceable, so only honour the forwarded
      # URL as a post-login redirect target if it resolves to a known, active
      # forward-auth application. Otherwise this is an open redirect: a spoofed
      # host would be stored and reflected into the signin `rd`, then followed
      # (with allow_other_host) after the user authenticates. Fall back to a
      # validated `rd` or, failing that, the IdP's own base URL.
      forwarded_url = "https://#{original_host}#{original_uri}" if original_host.present?
      app_url = validate_redirect_url(forwarded_url)
      original_url = app_url || redirect_url || base_url

      session[:return_to_after_authenticating] = original_url

      login_params = {rd: original_url, rm: request.method}
      # A browser on its way back to this app will need the state cookie to
      # exchange the token sign-in gives it.
      login_params[:fa_state] = forward_auth_signin_state if app_url
      login_url = "#{base_url}/signin?#{login_params.to_query}"

      redirect_to login_url, allow_other_host: true, status: :found
    end

    def render_forbidden(reason = nil)
      Rails.logger.info "ForwardAuth: Forbidden - #{reason}"
      response.headers["X-Auth-Reason"] = reason if reason.present?
      head :forbidden
    end

    def validate_redirect_url(url)
      return nil unless url.present?

      begin
        uri = URI.parse(url)
        return nil unless uri.is_a?(URI::HTTP) || uri.is_a?(URI::HTTPS)
        return nil unless Rails.env.development? || uri.scheme == "https"

        redirect_domain = uri.host.downcase
        return nil unless redirect_domain.present?

        matching_app = cached_forward_auth_apps.find do |app|
          app.active? && app.matches_domain?(redirect_domain)
        end

        matching_app ? url : nil
      rescue URI::InvalidURIError
        nil
      end
    end

    # Where the sign-in page is. It is never taken from `rd`, which a link to any
    # app can carry: that let the link send people to sign in at a page on
    # another app's host.
    def sign_in_base_url
      # CLINCH_HOST is the IdP's canonical origin and is mandatory in deployed
      # environments (enforced at boot in config/initializers/clinch_host.rb).
      # We never fall back to the request host: a spoofed X-Forwarded-Host would
      # otherwise redirect the login flow to an attacker-controlled origin. The
      # localhost default only applies to local dev/test.
      host = ENV["CLINCH_HOST"].presence || "http://localhost:3000"
      host.match?(%r{\Ahttps?://}) ? host : "https://#{host}"
    end
  end
end
