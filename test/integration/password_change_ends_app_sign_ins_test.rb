require "test_helper"

# Changing a password is how someone takes an account back, so apps signed in
# before it have to sign in again: what they hold, and what is on its way to
# them. API keys are the user's own to revoke, and go on working.
class PasswordChangeEndsAppSignInsTest < ActionDispatch::IntegrationTest
  include ActiveJob::TestHelper

  REDIRECT_URI = "https://notes.example.com/callback"

  setup do
    @user = User.create!(email_address: "apps@example.com", password: "password123")
    @application = Application.create!(name: "Notes", slug: "notes", app_type: "oidc", active: true, require_pkce: false,
      redirect_uris: [REDIRECT_URI].to_json, backchannel_logout_uri: "https://notes.example.com/backchannel-logout")
    @secret = @application.client_secret
    grant_everyone_access(@application)
    @consent = OidcUserConsent.record!(user: @user, application: @application, scopes: %w[openid])

    @access = OidcAccessToken.create!(user: @user, application: @application, scope: "openid")
    @refresh = OidcRefreshToken.create!(user: @user, application: @application, oidc_access_token: @access, scope: "openid")
    @code = OidcAuthorizationCode.create!(user: @user, application: @application, redirect_uri: REDIRECT_URI, scope: "openid")
    @device_code = OidcDeviceCode.create!(application: @application, scope: "openid")
    @device_code.approve!(user: @user, acr: "1", auth_time: Time.current.to_i)

    wiki = Application.create!(name: "Wiki", slug: "wiki-keys", app_type: "forward_auth", domain_pattern: "wiki.example.com", active: true)
    grant_everyone_access(wiki)
    @api_key = @user.api_keys.create!(name: "Backup script", application: wiki, all_groups: true)
  end

  {
    "changing it" => -> {
      post signin_path, params: {email_address: @user.email_address, password: "password123"}
      patch profile_path, params: {user: {password: "changed-12345", password_confirmation: "changed-12345", current_password: "password123"}}
      assert_redirected_to profile_path
    },
    "resetting it by email" => -> {
      put password_path(@user.password_reset_token), params: {password: "changed-12345", password_confirmation: "changed-12345"}
      assert_redirected_to signin_path
    },
    "an administrator changing it" => -> {
      post signin_path, params: {email_address: users(:alice).email_address, password: "password"}
      patch admin_user_path(@user), params: {user: {password: "changed-12345"}}
      assert_response :redirect
    }
  }.each do |name, change|
    test "#{name} ends what apps hold, and leaves API keys alone" do
      assert_enqueued_with(job: BackchannelLogoutJob) { instance_exec(&change) }
      assert @user.reload.authenticate("changed-12345"), "the password didn't change"

      # First, because refusing the refresh token revokes this one as well
      get "/oauth/userinfo", headers: {"Authorization" => "Bearer #{@access.plaintext_token}"}
      assert_response :unauthorized
      assert_refused "a refresh token", grant_type: "refresh_token", refresh_token: @refresh.token
      assert_refused "a code on its way", grant_type: "authorization_code", code: @code.plaintext_code, redirect_uri: REDIRECT_URI
      assert_refused "an approved device", grant_type: "urn:ietf:params:oauth:grant-type:device_code", device_code: @device_code.plaintext_device_code

      assert @api_key.reload.active?
      assert OidcUserConsent.exists?(@consent.id), "they'd have to approve the app again"
    end
  end

  test "changing something else leaves apps signed in" do
    assert_no_enqueued_jobs(only: BackchannelLogoutJob) { @user.update!(name: "New Name") }

    get "/oauth/userinfo", headers: {"Authorization" => "Bearer #{@access.plaintext_token}"}
    assert_response :success
    assert OidcAuthorizationCode.exists?(@code.id)
    assert @device_code.reload.approved?
  end

  test "someone else's password leaves this user's apps signed in" do
    users(:bob).update!(password: "changed-12345")

    assert @refresh.reload.active?
  end

  private

  def assert_refused(what, **params)
    post "/oauth/token", params: {client_id: @application.client_id, client_secret: @secret, **params}
    assert_response :bad_request, "#{what} still works"
    assert_nil response.parsed_body["access_token"]
  end
end
