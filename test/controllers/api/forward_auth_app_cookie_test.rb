require "test_helper"
require "minitest/mock"

# Each host behind ForwardAuth gets a cookie of its own (ADR 0009). Sign-in
# sends the browser back with a one-time token; /api/verify exchanges it for a
# cookie set on that host alone and naming it, and sends the browser on to the
# URL it was going to. An app that copies its cookie can't use it at another.
module Api
  class ForwardAuthAppCookieTest < ActionDispatch::IntegrationTest
    include ForwardAuthTokenCache

    COOKIE = Authentication::FORWARD_AUTH_APP_COOKIE
    STATE_COOKIE = Authentication::FORWARD_AUTH_STATE_COOKIE

    setup do
      @user = users(:bob)
      grant_everyone_access(Application.create!(name: "Wiki", slug: "wiki", app_type: "forward_auth", domain_pattern: "wiki.example.com", active: true))
      grant_everyone_access(Application.create!(name: "Grafana", slug: "grafana", app_type: "forward_auth", domain_pattern: "grafana.example.com", active: true))
      @session = @user.sessions.create!
    end

    # --- Exchanging the token ---------------------------------------------

    test "a token in X-Forwarded-Uri, as Traefik sends it, is exchanged for the app's cookie" do
      token = mint_token(@session, "wiki.example.com")

      get "/api/verify", headers: forwarded("wiki.example.com", "/pages/home?edit=1&fa_token=#{token}&lang=en")

      assert_response :found
      assert_equal "https://wiki.example.com/pages/home?edit=1&lang=en", response.location
      cookie = response_cookie_set(COOKIE)
      assert cookie, "the browser should take the app's cookie on with it"
      assert_no_match(/domain=/i, cookie, "the cookie is for the app's own host alone")
      assert_match(/path=\/(;|\z)/i, cookie)
      assert_match(/httponly/i, cookie)
      assert_match(/samesite=lax/i, cookie)
      assert_nil Rails.cache.read("forward_auth_token:#{token}"), "a token is good for one exchange"
    end

    test "a token passed on as a parameter, as Caddy's plain uri does, is exchanged too" do
      token = mint_token(@session, "wiki.example.com")

      get "/api/verify", params: {fa_token: token}, headers: forwarded("wiki.example.com", "/?fa_token=#{token}")

      assert_response :found
      assert_equal "https://wiki.example.com/", response.location
      assert response_cookie_set(COOKIE)
    end

    test "a token is read from X-Forwarded-Uri when the proxy gives /api/verify a query of its own" do
      token = mint_token(@session, "wiki.example.com")

      get "/api/verify", params: {rd: "https://clinch.example.com"}, headers: forwarded("wiki.example.com", "/?fa_token=#{token}")

      assert_response :found
      assert response_cookie_set(COOKIE)
    end

    test "the browser is sent on with the scheme and port it used" do
      token = mint_token(@session, "wiki.example.com")

      get "/api/verify", headers: forwarded("wiki.example.com:8080", "/?fa_token=#{token}", proto: "http")

      assert_equal "http://wiki.example.com:8080/", response.location
    end

    # TLS can end in front of the proxy, which then says http. Sent on to
    # http, the browser would withhold the cookie, which is Secure, and be
    # sent round again for ever.
    test "over HTTPS the browser is sent on over https, whatever X-Forwarded-Proto says" do
      Rails.env.stub(:production?, true) do
        state = SecureRandom.urlsafe_base64(32)
        cookies["__Host-#{STATE_COOKIE}"] = state
        token = mint_token(@session, "wiki.example.com", state: state)

        get "/api/verify", headers: forwarded("wiki.example.com:8443", "/?fa_token=#{token}", proto: "http")
      end

      assert_equal "https://wiki.example.com:8443/", response.location
    end

    test "with the cookie, the next request goes through" do
      exchange_token_for_cookie("wiki.example.com")

      get "/api/verify", headers: {"X-Forwarded-Host" => "wiki.example.com"}

      assert_response :ok
      assert_equal @user.email_address, response.headers["x-remote-user"]
    end

    test "a cookie for a host also works on another port of it, as the browser sends it there" do
      exchange_token_for_cookie("wiki.example.com")

      get "/api/verify", headers: {"X-Forwarded-Host" => "WIKI.example.com:8443"}

      assert_response :ok
    end

    test "a user the app turns away is given no cookie" do
      restricted = Application.create!(name: "Restricted", slug: "restricted", app_type: "forward_auth", domain_pattern: "restricted.example.com", active: true)
      restricted.allowed_groups << groups(:admin_group)
      token = mint_token(@session, "restricted.example.com")

      get "/api/verify", headers: forwarded("restricted.example.com", "/?fa_token=#{token}")

      assert_response :forbidden
      assert_nil response_cookie_set(COOKIE)
    end

    test "a remembered session's cookie lasts as long as the session" do
      @session.update!(remember_me: true, expires_at: 30.days.from_now)
      token = mint_token(@session, "wiki.example.com")

      get "/api/verify", headers: forwarded("wiki.example.com", "/?fa_token=#{token}")

      expires = response_cookie_set(COOKIE)[/expires=([^;]+)/i, 1]
      assert expires, "the cookie should survive the browser closing, as the session does"
      assert_in_delta @session.expires_at, Time.httpdate(expires), 5
    end

    test "without Remember me the cookie ends with the browser session" do
      token = mint_token(@session, "wiki.example.com")

      get "/api/verify", headers: forwarded("wiki.example.com", "/?fa_token=#{token}")

      assert_no_match(/expires=/i, response_cookie_set(COOKIE))
    end

    test "a forwarded URI that isn't a path doesn't send the browser elsewhere" do
      ["@evil.example/", "https://evil.example/", "/a b"].each do |uri|
        token = mint_token(@session, "wiki.example.com")

        get "/api/verify", params: {fa_token: token}, headers: forwarded("wiki.example.com", uri)

        assert_response :ok, "#{uri.inspect} should leave the browser where it is"
        assert_nil response.location
      end
    end

    # --- The cookie names its host -----------------------------------------

    test "an app's cookie is refused at another app" do
      exchange_token_for_cookie("wiki.example.com")

      get "/api/verify", headers: {"X-Forwarded-Host" => "grafana.example.com"}

      assert_response :found
      assert_equal "No session cookie", response.headers["x-auth-reason"]
      assert_nil response.headers["x-remote-user"]
    end

    test "presenting another app's cookie is not counted as a failed attempt" do
      exchange_token_for_cookie("wiki.example.com")

      get "/api/verify", headers: {"X-Forwarded-Host" => "grafana.example.com"}

      assert_nil Rails.application.config.forward_auth_cache.read("fa_fail:127.0.0.1"),
        "a browser at a second app carries the first one's cookie only if they share a host"
    end

    test "a cookie that isn't signed by Clinch is refused" do
      cookies[COOKIE] = {"session_id" => @session.id, "host" => "wiki.example.com"}.to_json

      get "/api/verify", headers: {"X-Forwarded-Host" => "wiki.example.com"}

      assert_response :found
      assert_equal "No session cookie", response.headers["x-auth-reason"]
    end

    test "the parent-domain cookie of earlier versions is no longer accepted" do
      sign_in_as(@user, cookie: Authentication::LEGACY_FORWARD_AUTH_COOKIE)

      get "/api/verify", headers: {"X-Forwarded-Host" => "wiki.example.com"}

      assert_response :found
      assert_equal "No session cookie", response.headers["x-auth-reason"]
    end

    test "a cookie whose session has ended is deleted" do
      exchange_token_for_cookie("wiki.example.com")
      @session.destroy

      get "/api/verify", headers: {"X-Forwarded-Host" => "wiki.example.com"}

      assert_response :found
      assert_equal "Invalid session", response.headers["x-auth-reason"]
      assert response_cookie_deletion(COOKIE, domain: nil), "the browser should stop presenting it"
    end

    # After sign-out each app's cookie stays in the browser until next
    # presented, often by a page's many requests at once. Its id is signed,
    # so it can't have been guessed.
    test "a cookie whose session has ended isn't counted as a failed attempt, however many requests bring it" do
      @session.destroy

      (Api::ForwardAuthController::RATE_LIMIT_MAX_FAILURES + 5).times do
        give_forward_auth_cookie(@session, "wiki.example.com")
        get "/api/verify", headers: {"X-Forwarded-Host" => "wiki.example.com"}
        assert_equal "Invalid session", response.headers["x-auth-reason"], "the address must not be locked out"
      end
      assert_nil Rails.application.config.forward_auth_cache.read("fa_fail:127.0.0.1")
    end

    test "over HTTPS the cookies take the __Host- prefix" do
      controller = Api::ForwardAuthController.new

      Rails.env.stub(:production?, true) do
        assert_equal "__Host-#{COOKIE}", controller.send(:forward_auth_app_cookie_name)
        assert_equal "__Host-#{STATE_COOKIE}", controller.send(:forward_auth_state_cookie_name)
        assert controller.send(:secure_cookies?)
      end
      assert_equal COOKIE, controller.send(:forward_auth_app_cookie_name)
      assert_equal STATE_COOKIE, controller.send(:forward_auth_state_cookie_name)
    end

    # --- The token is tied to the browser sent to sign in ------------------

    test "sending a browser to sign in gives it a state cookie, and sign-in the state" do
      get "/api/verify", headers: forwarded("wiki.example.com", "/pages/home")

      assert_response :found
      state = signin_state
      assert_match Authentication::FORWARD_AUTH_STATE_FORMAT, state
      cookie = response_cookie_set(STATE_COOKIE)
      assert_equal "#{STATE_COOKIE}=#{state}", cookie.split(";").first
      assert_no_match(/domain=/i, cookie, "the state is for the app's own host alone")
      assert_match(/path=\/(;|\z)/i, cookie)
      assert_match(/httponly/i, cookie)
      assert_match(/samesite=lax/i, cookie)
      assert_in_delta Authentication::FORWARD_AUTH_STATE_LIFETIME.from_now, Time.httpdate(cookie[/expires=([^;]+)/i, 1]), 5
    end

    test "a browser sent to sign in again keeps its state, so two tabs agree" do
      get "/api/verify", headers: forwarded("wiki.example.com", "/a")
      first = signin_state

      get "/api/verify", headers: forwarded("wiki.example.com", "/b")

      assert_equal first, signin_state
    end

    test "a token is refused in a browser without the state cookie it is tied to" do
      token = mint_token(@session, "wiki.example.com", state: SecureRandom.urlsafe_base64(32))

      get "/api/verify", headers: forwarded("wiki.example.com", "/?fa_token=#{token}")

      assert_response :found
      assert_equal "/signin", URI.parse(response.location).path, "the browser should go round for a token of its own"
      assert_nil response_cookie_set(COOKIE)
      assert Rails.cache.read("forward_auth_token:#{token}"), "the token is left for the browser it was issued to"
    end

    test "a token is refused in a browser holding another state" do
      give_forward_auth_state
      token = mint_token(@session, "wiki.example.com", state: SecureRandom.urlsafe_base64(32))

      get "/api/verify", headers: forwarded("wiki.example.com", "/?fa_token=#{token}")

      assert_response :found
      assert_nil response_cookie_set(COOKIE)
    end

    test "exchanging the token uses up the state" do
      exchange_token_for_cookie("wiki.example.com")

      assert response_cookie_deletion(STATE_COOKIE, domain: nil)
    end

    test "a token someone fetched for their own session can't sign another browser in to the app" do
      someone = open_session
      someone.post "/signin", params: {email_address: users(:alice).email_address, password: "password"}
      someone.get "/signin", params: {rd: "https://wiki.example.com/", fa_state: SecureRandom.urlsafe_base64(32)}
      lure = URI.parse(someone.response.location)
      assert_match(/fa_token=/, lure.query.to_s, "anyone signed in can get a token for an app")

      # This browser has been sent to sign in at the wiki before, so it holds
      # a state of its own; or holds none. Either way the token is refused.
      get "/api/verify", headers: forwarded("wiki.example.com", "/")
      get "/api/verify", headers: forwarded("wiki.example.com", lure.request_uri)

      assert_response :found
      assert_equal "/signin", URI.parse(response.location).path
      assert_nil response_cookie_set(COOKIE), "the browser must not be given a cookie for someone else's session"
    end

    # --- Where tokens are issued -------------------------------------------

    test "an app on another domain from Clinch's gets its cookie" do
      grant_everyone_access(Application.create!(name: "Elsewhere", slug: "elsewhere", app_type: "forward_auth", domain_pattern: "app.example.net", active: true))
      post "/signin", params: {email_address: @user.email_address, password: "password"}

      pass_forward_auth("app.example.net")
      get "/api/verify", headers: {"X-Forwarded-Host" => "app.example.net"}

      assert_response :ok
    end

    test "signing in on the way to a page of Clinch's own adds no token" do
      get "/profile"
      assert_redirected_to signin_path

      post "/signin", params: {email_address: @user.email_address, password: "password"}

      assert_response :see_other
      assert_no_match(/fa_token/, response.location)
    end

    # The token is the only way an app gets its cookie, so an app URL without
    # one would send the browser between the app and sign-in for ever.
    test "an app's own /oauth/ pages get a token like any of its others" do
      post "/signin", params: {email_address: @user.email_address, password: "password"}

      location = pass_forward_auth("wiki.example.com", path: "/oauth/authorize?client_id=x")

      assert_equal "https://wiki.example.com/oauth/authorize?client_id=x", location
    end

    test "Clinch's own /oauth/ pages get no token, even under an app's wildcard" do
      grant_everyone_access(Application.create!(name: "Everything", slug: "everything", app_type: "forward_auth", domain_pattern: "*.example.com", active: true))
      https!
      post "/signin", params: {email_address: @user.email_address, password: "password"}

      get "/signin", params: {rd: "https://www.example.com/oauth/authorize?client_id=x", fa_state: give_forward_auth_state}

      assert_response :redirect
      assert_equal "https://www.example.com/oauth/authorize?client_id=x", response.location
    end

    test "a signed-in browser sent to sign in without a state goes back with no token" do
      post "/signin", params: {email_address: @user.email_address, password: "password"}

      get "/signin", params: {rd: "https://wiki.example.com/"}

      assert_response :redirect
      assert_equal "https://wiki.example.com/", response.location, "/api/verify sends it round again, with a state"
    end

    private

    def signin_state
      Rack::Utils.parse_query(URI.parse(response.location).query)["fa_state"]
    end

    def forwarded(host, uri, proto: "https")
      {"X-Forwarded-Host" => host, "X-Forwarded-Uri" => uri, "X-Forwarded-Proto" => proto, "Accept" => "text/html"}
    end

    # A token as sign-in issues one, tied to a state the browser (the jar)
    # holds the cookie of, unless the test gives a state of its own.
    def mint_token(session, host, state: give_forward_auth_state)
      SecureRandom.urlsafe_base64(32).tap do |token|
        Rails.cache.write("forward_auth_token:#{token}", {session_id: session.id, host: host, state: state}, expires_in: 60.seconds)
      end
    end

    def exchange_token_for_cookie(host)
      get "/api/verify", headers: forwarded(host, "/?fa_token=#{mint_token(@session, host)}")
      assert_response :found
      assert response_cookie_set(COOKIE)
    end
  end
end
