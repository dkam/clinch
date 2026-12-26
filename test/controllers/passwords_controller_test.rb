require "test_helper"

class PasswordsControllerTest < ActionDispatch::IntegrationTest
  setup { @user = users(:bob) }

  test "new" do
    get new_password_path
    assert_response :success
  end

  test "create" do
    post passwords_path, params: {email_address: @user.email_address}
    assert_enqueued_email_with PasswordsMailer, :reset, args: [@user]
    assert_redirected_to signin_path

    follow_redirect!
    assert_notice "reset instructions sent"
  end

  test "create for an unknown user redirects but sends no mail" do
    post passwords_path, params: {email_address: "missing-user@example.com"}
    assert_enqueued_emails 0
    assert_redirected_to signin_path

    follow_redirect!
    assert_notice "reset instructions sent"
  end

  test "edit" do
    get edit_password_path(@user.generate_token_for(:password_reset))
    assert_response :success
  end

  test "edit with invalid password reset token" do
    get edit_password_path("invalid token")
    assert_redirected_to new_password_path

    follow_redirect!
    assert_notice "reset link is invalid"
  end

  test "update" do
    assert_changes -> { @user.reload.password_digest } do
      put password_path(@user.generate_token_for(:password_reset)), params: {password: "newpassword", password_confirmation: "newpassword"}
      assert_redirected_to signin_path
    end

    follow_redirect!
    assert_notice "Password has been reset"
  end

  test "update with non matching passwords" do
    token = @user.password_reset_token
    assert_no_changes -> { @user.reload.password_digest } do
      put password_path(token), params: {password: "no", password_confirmation: "match"}
      assert_redirected_to edit_password_path(token)
    end

    follow_redirect!
    assert_notice "Passwords did not match"
  end

  test "an empty password is refused, and the old one kept" do
    token = @user.generate_token_for(:password_reset)
    assert_no_changes -> { @user.reload.password_digest } do
      put password_path(token), params: {password: "", password_confirmation: ""}
    end
    assert_redirected_to edit_password_path(token)
  end

  test "a reset lists passkeys and API keys, and removes only those ticked" do
    kept, strange = %w[Laptop Stranger].map { |name| passkey(name) }
    kept_key, strange_key = %w[Mine Theirs].map { |name| api_key(name) }
    others = passkey("Somebody else's", user: users(:alice))
    token = @user.generate_token_for(:password_reset)

    get edit_password_path(token)
    assert_select "input[name='remove_passkey_ids[]']:not([checked])", 2
    assert_select "input[name='revoke_api_key_ids[]']:not([checked])", 2

    put password_path(token), params: {
      password: "newpassword", password_confirmation: "newpassword",
      remove_passkey_ids: [strange.id, others.id], revoke_api_key_ids: [strange_key.id]
    }

    assert_equal [kept], @user.webauthn_credentials.reload.to_a
    assert WebauthnCredential.exists?(others.id)
    assert strange_key.reload.revoked?
    assert_not kept_key.reload.revoked?
    assert_enqueued_email_with SecurityMailer, :passkey_removed, args: ->(args) { args.last[:nickname] == "Stranger" }
  end

  test "a mistyped confirmation removes nothing" do
    key = passkey("Laptop")
    put password_path(@user.generate_token_for(:password_reset)),
      params: {password: "one-password", password_confirmation: "another", remove_passkey_ids: [key.id]}
    assert WebauthnCredential.exists?(key.id)
  end

  # Whoever reads their email could otherwise do away with the passkey.
  test "someone who must use a passkey can't remove theirs by a reset" do
    key = passkey("Laptop")
    @user.update!(webauthn_required: true)
    token = @user.generate_token_for(:password_reset)

    get edit_password_path(token)
    assert_select "input[name='remove_passkey_ids[]']", 0

    put password_path(token),
      params: {password: "newpassword", password_confirmation: "newpassword", remove_passkey_ids: [key.id]}
    assert WebauthnCredential.exists?(key.id)
  end

  private

  def passkey(nickname, user: @user)
    user.webauthn_credentials.create!(external_id: SecureRandom.hex, public_key: "x", sign_count: 0,
      nickname: nickname, authenticator_type: "platform")
  end

  def api_key(name)
    app = Application.find_or_create_by!(slug: "webdav") { |a|
      a.assign_attributes(name: "WebDAV", app_type: "forward_auth", domain_pattern: "webdav.example.com", active: true,
        allowed_groups: [groups(:everyone)])
    }
    @user.api_keys.create!(name: name, application: app, all_groups: true)
  end

  def assert_notice(text)
    assert_select "div", /#{text}/
  end
end
