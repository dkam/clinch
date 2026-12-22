require "test_helper"

# The IdP session cookie stays on the auth host (CLN-10). Apps behind
# ForwardAuth don't receive it, nor any cookie set on the parent domain: each
# gets a cookie of its own from /api/verify, in exchange for the one-time token
# that sign-in sends the browser back with (ADR 0009).
#
# Earlier versions put the session cookie, and later a forward-auth cookie, on
# the parent domain. A browser only removes a cookie when the deletion names
# the same domain, so Clinch deletes them there whenever a browser presents
# them.
class SessionCookieDomainTest < ActionDispatch::IntegrationTest
  include ForwardAuthTokenCache

  LEGACY = "clinch_forward_auth"
  SESSION = Authentication::SESSION_COOKIE

  # What /api/verify passes to sign-in, the value of the cookie it gives the
  # browser on the app's host; the token is tied to it.
  STATE = SecureRandom.urlsafe_base64(32)

  setup do
    host! "auth.example.com"
    @user = users(:alice)
    grant_everyone_access Application.create!(name: "Proxied", slug: "proxied", app_type: "forward_auth", domain_pattern: "app.example.com", active: true)
  end

  test "the session cookie stays on the auth host when a ForwardAuth app exists" do
    sign_in

    assert_no_match(/domain=/i, response_cookie_set(SESSION))
  end

  test "signing in sets no cookie on the parent domain" do
    sign_in

    assert_nil response_cookie_set(LEGACY)
    assert_nil response_cookie_set(Authentication::FORWARD_AUTH_APP_COOKIE), "an app's cookie comes from /api/verify, on the app's host"
    Array(response.headers["Set-Cookie"]).flat_map { |h| h.split("\n") }.reject { |c| cookie_deletion?(c) }.each do |cookie|
      assert_no_match(/domain=/i, cookie)
    end
  end

  test "signing in deletes an earlier version's forward-auth cookie" do
    cookies[LEGACY] = "from-an-earlier-version"

    sign_in

    assert response_cookie_deletion(LEGACY, domain: ".example.com"), "apps would go on receiving it"
  end

  test "an app's cookie is not accepted as a session on Clinch" do
    sign_in
    pass_forward_auth("app.example.com")
    app_cookie = cookies[Authentication::FORWARD_AUTH_APP_COOKIE]
    assert app_cookie.present?

    cookies.delete(SESSION)
    cookies[SESSION] = app_cookie
    get root_path

    assert_redirected_to signin_path
  end

  test "signing in clears a session cookie an earlier version left, there and on this host" do
    give_legacy_session_cookie

    sign_in

    assert response_cookie_deletion("session_id", domain: ".example.com"), "an earlier version's parent-domain session cookie would linger"
    assert response_cookie_deletion("session_id", domain: nil)
  end

  test "an earlier version's session cookie is no longer accepted" do
    # Its name could be set by any host under the parent domain, with an
    # attacker's own session in it.
    give_legacy_session_cookie

    get root_path

    assert_redirected_to signin_path
  end

  test "another app's session_id on the parent domain neither gets in the way nor is lost" do
    cookies["session_id"] = "belongs-to-another-app"

    sign_in
    assert_empty response_cookies("session_id"), "the other app would sign its user out"
    get root_path
    assert_response :success

    delete signout_path
    assert_empty response_cookies("session_id")
  end

  test "over HTTPS no other host can set the session cookie" do
    Rails.env.stub(:production?, true) do
      https!
      post signin_path, params: {email_address: @user.email_address, password: "password"}

      cookie = response_cookie_set("__Host-clinch_session_id")
      # What browsers demand of the prefix, or they drop the cookie
      assert_match(/;\s*secure/i, cookie)
      assert_match(/;\s*path=\/(;|\z)/i, cookie)
      assert_no_match(/domain=/i, cookie)
      assert_match(/;\s*httponly/i, cookie)
    end
  end

  test "signing out deletes the session cookie and an earlier forward-auth cookie" do
    sign_in
    cookies[LEGACY] = "from-an-earlier-version"

    delete signout_path

    assert response_cookie_deletion(SESSION, domain: nil)
    assert response_cookie_deletion(LEGACY, domain: ".example.com")
  end

  test "signing out through OIDC logout deletes the session cookie" do
    sign_in
    cookies[LEGACY] = "from-an-earlier-version"

    post confirm_logout_path

    assert response_cookie_deletion(SESSION, domain: nil), "the session is gone, but the browser would keep sending its cookie"
    assert response_cookie_deletion(LEGACY, domain: ".example.com")
  end

  # /api/verify sends a browser with no cookie for the app to /signin. One that
  # is signed in on the auth host goes straight back with a one-time token.
  test "a signed-in browser is sent back to the app with a one-time token" do
    sign_in

    get signin_path, params: {rd: "https://app.example.com/dashboard?tab=1", fa_state: STATE}

    assert_response :redirect
    assert_match %r{\Ahttps://app\.example\.com/dashboard\?tab=1&fa_token=[\w-]+\z}, response.location
    assert_nil response_cookie_set(LEGACY)
  end

  test "sending a signed-in browser back moves its session cookie onto the auth host" do
    sign_in
    cookies[LEGACY] = "from-an-earlier-version"

    get signin_path, params: {rd: "https://app.example.com/dashboard"}

    assert_no_match(/domain=/i, response_cookie_set(SESSION))
    assert response_cookie_deletion(LEGACY, domain: ".example.com")
  end

  # The app's cookie is set on the app's own host, so the app needn't share a
  # parent domain with Clinch.
  test "a signed-in browser is sent back to an app on another domain" do
    grant_everyone_access Application.create!(name: "Elsewhere", slug: "elsewhere", app_type: "forward_auth", domain_pattern: "app.example.net", active: true)
    sign_in

    get signin_path, params: {rd: "https://app.example.net/", fa_state: STATE}

    assert_response :redirect
    assert_match %r{\Ahttps://app\.example\.net/\?fa_token=}, response.location
  end

  test "reached by IP address, a signed-in browser is sent back to any ForwardAuth app" do
    host! "192.168.1.10"
    Application.create!(name: "Same host", slug: "same-host", app_type: "forward_auth", domain_pattern: "192.168.1.10", active: true)
    sign_in

    get signin_path, params: {rd: "https://192.168.1.10:8443/", fa_state: STATE}
    assert_match %r{\Ahttps://192\.168\.1\.10:8443/\?fa_token=}, response.location

    get signin_path, params: {rd: "https://app.example.com/", fa_state: STATE}
    assert_match %r{\Ahttps://app\.example\.com/\?fa_token=}, response.location
  end

  test "a signed-in browser is not sent to a host that isn't a ForwardAuth app" do
    sign_in

    get signin_path, params: {rd: "https://evil.example.net/"}

    assert_redirected_to root_url
  end

  private

  def give_legacy_session_cookie
    ActionDispatch::TestRequest.create.cookie_jar.tap do |jar|
      jar.signed[:session_id] = @user.sessions.create!.id
      cookies["session_id"] = jar[:session_id]
    end
  end

  def sign_in(remember_me: "0")
    post signin_path, params: {email_address: @user.email_address, password: "password", remember_me: remember_me}
    assert_response :redirect
    assert response_cookie_set(SESSION), "signing in should set the session cookie"
  end
end
