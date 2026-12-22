require "application_system_test_case"

# Passkey sign-in in a real browser, against Chrome's virtual authenticator.
# The browser's half of the ceremony (the webauthn Stimulus controller) can't
# be reached from an integration test, and is where sign-in went wrong: the
# server was never told which app to go back to, and a second click told
# someone it had just signed in that their session had expired.
class PasskeySignInTest < ApplicationSystemTestCase
  include SessionTestHelper

  # Nothing but the test server resolves, so being sent on to an app shows up
  # as its URL in the address bar without a request leaving the machine.
  driven_by :selenium, using: :headless_chrome, screen_size: [1400, 1400], options: {name: :passkey_chrome} do |options|
    options.add_argument("--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1")
  end

  setup do
    # A passkey belongs to a domain, never an IP address.
    @app_host_was = Capybara.app_host
    visit "/up"
    @origin = "http://localhost:#{page.server.port}"
    Capybara.app_host = @origin
    @webauthn_was = [WebAuthn.configuration.allowed_origins, WebAuthn.configuration.rp_id]
    WebAuthn.configuration.allowed_origins = [@origin]
    WebAuthn.configuration.rp_id = "localhost"

    options = Selenium::WebDriver::VirtualAuthenticatorOptions.new(
      protocol: :ctap2, transport: :internal, resident_key: true, user_verification: true, user_verified: true
    )
    visit "/up"
    @authenticator = page.driver.browser.add_virtual_authenticator(options)

    @forgery_was = ActionController::Base.allow_forgery_protection
    ActionController::Base.allow_forgery_protection = true

    @user = User.create!(email_address: "passkey-browser@example.com", password: "password123")
    enroll_passkey
  end

  teardown do
    ActionController::Base.allow_forgery_protection = @forgery_was
    @authenticator&.remove!
    Capybara.app_host = @app_host_was
    WebAuthn.configuration.allowed_origins, WebAuthn.configuration.rp_id = @webauthn_was
  end

  test "signing in on the way to an app goes on to the app" do
    Application.create!(name: "Wiki", slug: "wiki-passkey", app_type: "forward_auth", domain_pattern: "wiki.example.com", active: true)

    visit "/signin?#{{rd: "https://wiki.example.com/page?a=1", fa_state: SecureRandom.urlsafe_base64(32)}.to_query}"
    sign_in_with_passkey

    assert_current_path(%r{\Ahttps://wiki\.example\.com/page\?a=1}, url: true, wait: 5)
  end

  test "clicking twice signs in once, with no error" do
    visit signin_path
    offer_passkey
    page.execute_script(<<~JS)
      const button = [...document.querySelectorAll("button")].find((b) => b.textContent.includes("Continue with Passkey"));
      window.shown = [];
      const error = document.querySelector("[data-webauthn-target=error]");
      new MutationObserver(() => { if (error.textContent) sessionStorage.setItem("shown", error.textContent) }).observe(error, {childList: true, characterData: true, subtree: true});
      button.click();
      button.click();
    JS

    assert_current_path root_path, wait: 5
    assert_nil page.evaluate_script("sessionStorage.getItem('shown')")
    assert_equal 1, @user.sessions.count
  end

  test "a sign-in page whose security token is out of date still signs in" do
    # A browser that restores several tabs opens /signin in each at once. Each
    # response starts a session of its own, and only the last one's is kept.
    visit signin_path
    offer_passkey
    page.driver.browser.manage.delete_cookie("_clinch_session")
    click_on "Continue with Passkey"

    assert_current_path root_path, wait: 5
    assert_equal 1, @user.sessions.count
  end

  test "going back to the sign-in page once signed in goes on instead" do
    visit signin_path
    sign_in_with_passkey
    assert_current_path root_path, wait: 5

    page.go_back

    assert_current_path root_path, wait: 5
    assert_no_button "Sign in"
    assert_equal 1, @user.sessions.count
  end

  test "remember me goes for a passkey too" do
    visit signin_path
    offer_passkey
    check "Remember me for 30 days"
    click_on "Continue with Passkey"

    assert_current_path root_path, wait: 5
    assert Session.find_by!(user: @user).remember_me
  end

  test "the passkey is offered for an address already filled in, and not for one without" do
    visit signin_path(email_address: @user.email_address)
    assert_button "Continue with Passkey"

    fill_in "Email Address", with: "nobody@example.com"
    find("h1").click
    assert_no_button "Continue with Passkey"
    assert_field "Password"
  end

  test "a refusal says why, and can be tried again" do
    visit signin_path
    offer_passkey
    @user.update!(status: :disabled)
    click_on "Continue with Passkey"
    assert_text "User not found or WebAuthn not available"

    @user.update!(status: :active)
    click_on "Continue with Passkey"
    assert_current_path root_path, wait: 5
  end

  test "an app asking for a fresh sign-in gets one, once" do
    app = Application.create!(name: "Fresh", slug: "fresh-passkey", app_type: "oidc", redirect_uris: ["https://fresh.example.com/cb"].to_json, active: true, require_pkce: false, skip_consent: true)
    grant_everyone_access(app)
    @user.groups << app.allowed_groups.first unless @user.groups.include?(app.allowed_groups.first)

    visit "/oauth/authorize?#{{client_id: app.client_id, redirect_uri: "https://fresh.example.com/cb", response_type: "code", scope: "openid", prompt: "login", state: "s"}.to_query}"
    sign_in_with_passkey

    assert_current_path(%r{\Ahttps://fresh\.example\.com/cb\?code=}, url: true, wait: 5)
    assert_equal 1, @user.sessions.count
  end

  private

  def enroll_passkey
    visit signin_path
    fill_in "Email Address", with: @user.email_address
    fill_in "Password", with: "password123"
    click_on "Sign in"
    assert_current_path root_path
    visit profile_path
    fill_in "Passkey Name", with: "Virtual key"
    click_on "Add New Passkey"
    assert_text "registered successfully"
    @user.sessions.destroy_all
    page.driver.browser.manage.delete_all_cookies
  end

  def offer_passkey
    fill_in "Email Address", with: @user.email_address
    find("h1").click
    assert_button "Continue with Passkey"
  end

  def sign_in_with_passkey
    offer_passkey
    click_on "Continue with Passkey"
  end
end
