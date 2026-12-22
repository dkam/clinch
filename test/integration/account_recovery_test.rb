require "test_helper"

# What changing or guessing at a password does, and doesn't, leave behind.
class AccountRecoveryTest < ActionDispatch::IntegrationTest
  include ActionMailer::TestHelper

  setup do
    @original_cache = Rails.cache
    Rails.cache = ActiveSupport::Cache::MemoryStore.new
    @user = User.create!(email_address: "recovery@example.com", password: "password123")
  end

  teardown { Rails.cache = @original_cache }

  test "resetting the password drops an email change someone else asked for" do
    @user.request_email_change("intruder@example.com")
    link = @user.generate_token_for(:email_confirmation)

    put password_path(@user.generate_token_for(:password_reset)), params: {password: "recovered123", password_confirmation: "recovered123"}
    patch email_confirmation_path(link)

    assert_equal "recovery@example.com", @user.reload.email_address
    assert_nil @user.unconfirmed_email
  end

  test "guesses at the current password share the sign-in limit" do
    @user.enable_totp!
    sign_in_as(@user)
    before = @user.reload.attributes.except("updated_at")

    {
      "changing the password" => -> { patch profile_path, params: {user: {password: "newpassword1", password_confirmation: "newpassword1", current_password: it}} },
      "changing the address" => -> { patch profile_path, params: {user: {email_address: "elsewhere@example.com", current_password: it}} },
      "turning off 2FA" => -> { delete totp_path, params: {password: it} },
      "new backup codes" => -> { post create_new_backup_codes_totp_path, params: {password: it} }
    }.each do |name, attempt|
      Rails.cache.clear
      SignInThrottle::LIMITS[:password].times { attempt.call("wrong") }
      attempt.call("password123")

      assert_equal before, @user.reload.attributes.except("updated_at"), "#{name} went ahead with no guesses left"
    end
  end

  test "confirming one's own password doesn't vouch for a session swapped in after" do
    intruder = User.create!(email_address: "intruder@example.com", password: "password123")
    post signin_path, params: {email_address: intruder.email_address, password: "password123"}

    sign_in_as(@user)
    get new_totp_path

    assert_redirected_to new_reauthentication_path
  end

  test "accepting an invitation doesn't skip 2FA the user already has" do
    @user.enable_totp!
    @user.update!(status: :pending_invitation)

    put invitation_path(@user.generate_token_for(:invitation_login)), params: {password: "newpassword1", password_confirmation: "newpassword1"}

    assert_redirected_to signin_path
    assert_equal 0, @user.sessions.count
    assert @user.reload.active?
    assert @user.authenticate("newpassword1")
  end

  test "an administrator setting a password signs the user out and tells them" do
    @user.sessions.create!
    admin = users(:alice)
    admin.groups << Group.create!(name: "recovery admins", admin: true)
    sign_in_as(admin)
    confirm_password

    assert_enqueued_email_with SecurityMailer, :password_changed, args: ->(args) { args.first == @user } do
      patch admin_user_path(@user), params: {user: {email_address: @user.email_address, status: "active", password: "chosenbyadmin1"}}
    end

    assert_equal 0, @user.sessions.count
    assert_equal 1, admin.sessions.count
  end

  test "an administrator changing their own password stays signed in" do
    admin = users(:alice)
    admin.groups << Group.create!(name: "recovery admins", admin: true)
    elsewhere = admin.sessions.create!
    sign_in_as(admin)
    confirm_password

    patch admin_user_path(admin), params: {user: {email_address: admin.email_address, status: "active", password: "chosenbyadmin1"}}

    assert_equal [Current.session&.id || admin.sessions.sole.id], admin.sessions.pluck(:id)
    assert_not Session.exists?(elsewhere.id)
  end

  test "editing a user without touching the password leaves them signed in" do
    @user.sessions.create!
    admin = users(:alice)
    admin.groups << Group.create!(name: "recovery admins", admin: true)
    sign_in_as(admin)
    confirm_password

    patch admin_user_path(@user), params: {user: {email_address: @user.email_address, status: "active", password: "", name: "New name"}}

    assert_equal "New name", @user.reload.name
    assert_equal 1, @user.sessions.count
  end
end
