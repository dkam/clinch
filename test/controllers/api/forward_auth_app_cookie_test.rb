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

    setup do
      @user = users(:bob)
      @app = grant_everyone_access(Application.create!(name: "Wiki", slug: "wiki", app_type: "forward_auth", domain_pattern: "wiki.example.com", active: true))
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

    test "over HTTPS the cookie takes the __Host- prefix" do
      controller = Api::ForwardAuthController.new

      Rails.env.stub(:production?, true) do
        assert_equal "__Host-#{COOKIE}", controller.send(:forward_auth_app_cookie_name)
        assert controller.send(:secure_cookies?)
      end
      assert_equal COOKIE, controller.send(:forward_auth_app_cookie_name)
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

    private

    def forwarded(host, uri, proto: "https")
      {"X-Forwarded-Host" => host, "X-Forwarded-Uri" => uri, "X-Forwarded-Proto" => proto, "Accept" => "text/html"}
    end

    def mint_token(session, host)
      SecureRandom.urlsafe_base64(32).tap do |token|
        Rails.cache.write("forward_auth_token:#{token}", {session_id: session.id, host: host}, expires_in: 60.seconds)
      end
    end

    def exchange_token_for_cookie(host)
      get "/api/verify", headers: forwarded(host, "/?fa_token=#{mint_token(@session, host)}")
      assert_response :found
      assert response_cookie_set(COOKIE)
    end
  end
end
