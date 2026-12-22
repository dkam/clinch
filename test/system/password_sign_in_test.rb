require "application_system_test_case"

# Signing in with a password on the way to an app, in a real browser. The app
# is on another site, and a form that ends there gets there only if the browser
# submits it itself (Turbo's fetch can't follow it) and the page's form-action
# allows that site. Otherwise the page just sits there, signed in, saying
# nothing. An integration test follows the redirects and sees none of this.
class PasswordSignInTest < ApplicationSystemTestCase
  include SessionTestHelper

  # As in PasskeySignInTest: being sent on to an app shows up as its URL in the
  # address bar without a request leaving the machine.
  driven_by :selenium, using: :headless_chrome, screen_size: [1400, 1400], options: {name: :password_chrome} do |options|
    options.add_argument("--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1")
  end

  setup do
    @user = User.create!(email_address: "password-browser@example.com", password: "password123")
    @wiki = Application.create!(name: "Wiki", slug: "wiki-password", app_type: "forward_auth", domain_pattern: "wiki.example.com", active: true)
    @reader = applications(:kavita_app)
  end

  # Where each kind of app sends the browser, and where it should end up.
  def to_wiki
    visit "/signin?#{{rd: "https://wiki.example.com/page?a=1", fa_state: SecureRandom.urlsafe_base64(32)}.to_query}"
  end

  def assert_at_wiki
    assert_current_path(%r{\Ahttps://wiki\.example\.com/page\?a=1}, url: true, wait: 5)
  end

  def to_reader
    visit "/oauth/authorize?#{{client_id: @reader.client_id, redirect_uri: @reader.parsed_redirect_uris.first, response_type: "code", scope: "openid", state: "s"}.to_query}"
  end

  def assert_at_reader
    assert_current_path(%r{\Ahttps://kavita\.example\.com/signin-oidc\?code=}, url: true, wait: 5)
  end

  def allow_reader
    grant_everyone_access(@reader)
    OidcUserConsent.record!(user: @user, application: @reader, scopes: %w[openid])
  end

  def sign_in_with_password
    fill_in "Email Address", with: @user.email_address
    fill_in "Password", with: "password123"
    click_on "Sign in"
  end

  %w[wiki reader].each do |app|
    test "a password goes on to the #{app}" do
      allow_reader
      send(:"to_#{app}")
      sign_in_with_password

      send(:"assert_at_#{app}")
    end

    test "a password and a code go on to the #{app}" do
      allow_reader
      @user.enable_totp!
      @user.update!(last_otp_at: nil)
      send(:"to_#{app}")
      sign_in_with_password
      fill_in "Verification Code", with: ROTP::TOTP.new(@user.totp_secret).now
      click_on "Verify"

      send(:"assert_at_#{app}")
    end

    test "setting up a required second factor goes on to the #{app}" do
      allow_reader
      @user.update!(totp_required: true)
      send(:"to_#{app}")
      sign_in_with_password
      fill_in "Verification Code", with: ROTP::TOTP.new(find("code").text).now
      click_on "Verify and Enable 2FA"
      click_on "Continue to Sign In", wait: 15 # hashing the backup codes is slow

      send(:"assert_at_#{app}")
    end
  end

  test "resetting a forgotten password on the way to an app still goes on to it" do
    to_wiki
    # The link arrives by email, so it opens a page of its own
    visit edit_password_path(@user.password_reset_token)
    all("input[type=password]").each { |field| field.fill_in with: "password123-new" }
    find("[type=submit]").click
    assert_text "Password has been reset."
    fill_in "Email Address", with: @user.email_address
    fill_in "Password", with: "password123-new"
    click_on "Sign in"

    assert_at_wiki
  end

  test "someone without access to the app is told so" do
    to_reader
    sign_in_with_password

    assert_text "You do not have permission to access this application", wait: 5
  end
end
