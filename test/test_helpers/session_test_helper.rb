module SessionTestHelper
  def sign_in_as(user, cookie: Authentication.session_cookie_name)
    Current.session = user.sessions.create!

    ActionDispatch::TestRequest.create.cookie_jar.tap do |cookie_jar|
      cookie_jar.signed[cookie] = Current.session.token
      cookies[cookie.to_s] = cookie_jar[cookie]
    end
  end

  # What an app behind the proxy receives once its user has signed in and
  # been sent back to it: that host's own cookie, naming the session and the
  # host, and not the session cookie, which stays on the auth host.
  def sign_in_to_forward_auth_as(user, host: "test.example.com", remember_me: false)
    Current.session = user.sessions.create!(remember_me: remember_me)
    give_forward_auth_cookie(Current.session, host)
    Current.session
  end

  # Replaces the jar's app cookie with one for `host`. The jar keeps one
  # cookie per name, where a browser keeps one per host, so a test that moves
  # between apps gives itself each app's cookie as it goes.
  def give_forward_auth_cookie(session, host)
    name = Authentication::FORWARD_AUTH_APP_COOKIE
    bound = host.to_s.downcase.sub(/:\d+\z/, "")

    ActionDispatch::TestRequest.create.cookie_jar.tap do |cookie_jar|
      cookie_jar.signed[name] = {value: {"session_token" => session.token, "host" => bound}}
      cookies[name] = cookie_jar[name]
    end
  end

  # What a browser does at an app behind the proxy when it has no cookie for
  # it: /api/verify sends it to sign in; signed in, it is sent straight back
  # with a one-time token; /api/verify exchanges the token. Needs a session
  # on the auth host, from signing in through /signin. The exchange is the
  # last response, for the test to judge: a 403 if the user may not use the
  # app, otherwise a redirect setting the app's cookie (pass_forward_auth).
  def bounce_through_signin(host, path: "/")
    headers = {"X-Forwarded-Host" => host, "X-Forwarded-Uri" => path, "X-Forwarded-Proto" => "https", "Accept" => "text/html"}

    get "/api/verify", headers: headers
    assert_response :redirect
    assert_equal "/signin", URI.parse(response.location).path, "a browser without #{host}'s cookie should be sent to sign in"

    follow_to_signin
    assert_response :redirect
    back = URI.parse(response.location)
    assert_equal host.downcase.sub(/:\d+\z/, ""), back.host, "a signed-in browser should be sent back to #{host}"
    assert_match(/(\A|&)fa_token=/, back.query.to_s, "the browser should be sent back with a one-time token")

    get "/api/verify", headers: headers.merge("X-Forwarded-Uri" => back.request_uri)
  end

  # Opens the sign-in page /api/verify sent the browser to, as the browser
  # does, so that sign-in keeps the fa_state its token will be tied to.
  def follow_to_signin(location = response.location)
    get "/signin", params: Rack::Utils.parse_query(URI.parse(location).query)
  end

  # The state cookie /api/verify gives a browser as it sends it to sign in,
  # for a test that mints a token by hand to tie to it. Like the app cookie,
  # the jar keeps one, where a browser keeps one per host.
  def give_forward_auth_state
    SecureRandom.urlsafe_base64(32).tap do |state|
      cookies[Authentication::FORWARD_AUTH_STATE_COOKIE] = state
    end
  end

  # bounce_through_signin, for an app the user may use. Leaves the jar
  # holding that app's cookie, and returns where the browser was sent on to.
  def pass_forward_auth(host, path: "/")
    bounce_through_signin(host, path: path)
    assert_response :redirect, "the one-time token should be exchanged for #{host}'s cookie"
    assert response_cookie_set(Authentication::FORWARD_AUTH_APP_COOKIE), "exchanging the token should set #{host}'s cookie"
    response.location
  end

  # sign_in_as sets only the session cookie. Adding an API key, passkey or
  # authenticator also needs a recently confirmed password (RecentAuthentication).
  def confirm_password(password = "password")
    post "/reauthenticate", params: {password: password}
  end

  def sign_out
    Current.session&.destroy!
    cookies.delete(Authentication.session_cookie_name)
  end

  # The last response's Set-Cookie headers for the cookie `name`.
  def response_cookies(name)
    Array(response.headers["Set-Cookie"]).flat_map { |h| h.split("\n") }
      .select { |c| c.start_with?("#{name}=") }
  end

  # The header setting `name`, not a deletion sent alongside it.
  def response_cookie_set(name)
    response_cookies(name).find { |c| !cookie_deletion?(c) }
  end

  # The deletion of `name` under the given domain (nil: host-only) and path "/",
  # which the cookie is set with; left out, the browser would use the request's
  # directory.
  def response_cookie_deletion(name, domain:)
    response_cookies(name).find do |c|
      cookie_deletion?(c) && c.match?(/path=\/(;|\z)/i) &&
        (domain ? c.match?(/domain=#{Regexp.escape(domain)}(;|\z)/i) : !c.match?(/domain=/i))
    end
  end

  def cookie_deletion?(header)
    header.match?(/max-age=0|expires=Thu, 01 Jan 1970/i)
  end

  # The signed request a consent page puts in its form, which approving or
  # denying it has to send back.
  def consent_request
    css_select("input[name=consent_request]").first["value"]
  end

  # Attach the auto-assign "everyone" group to the given app so existing tests
  # written under the old "empty allowed_groups = public" rule keep working.
  # New tests should attach groups explicitly to model real access intent.
  def grant_everyone_access(app)
    everyone = begin
      groups(:everyone)
    rescue
      Group.find_by(auto_assign: true)
    end
    app.allowed_groups << everyone unless app.allowed_groups.include?(everyone)
    app
  end
end

# One-time forward-auth tokens live in Rails.cache, a null store in tests.
# A test that signs in and is sent back to an app (pass_forward_auth) needs
# them kept, so it includes this for a memory store of its own.
module ForwardAuthTokenCache
  extend ActiveSupport::Concern

  included do
    setup do
      @cache_before_forward_auth_tokens = Rails.cache
      Rails.cache = ActiveSupport::Cache::MemoryStore.new
    end

    teardown do
      Rails.cache = @cache_before_forward_auth_tokens
    end
  end
end

ActiveSupport.on_load(:action_dispatch_integration_test) do
  include SessionTestHelper
end
