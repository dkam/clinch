require "test_helper"

# Who did what: sign-ins, changes to accounts and what administrators change
# are kept where an administrator can look them up.
class AuditLogTest < ActionDispatch::IntegrationTest
  setup do
    @admin = users(:two)
    @bob = users(:bob)
  end

  # --- Signing in --------------------------------------------------------------

  test "signing in and out" do
    post signin_path, params: {email_address: @bob.email_address, password: "password"}, headers: {"User-Agent" => "Test Browser"}
    event = last_event
    assert_equal ["signed in", @bob.email_address, "a password"], [event.action, event.actor_email, event.details["with"]]
    assert_equal ["127.0.0.1", "Test Browser"], [event.ip_address, event.user_agent]

    delete signout_path
    assert_equal ["signed out", @bob.email_address], [last_event.action, last_event.actor_email]
  end

  test "how someone signed in" do
    @bob.enable_totp!
    codes = @bob.send(:generate_backup_codes)
    @bob.save!

    sign_in_with_second_step ROTP::TOTP.new(@bob.totp_secret).now
    assert_equal "a password and an authenticator code", last_event.details["with"]
    delete signout_path

    sign_in_with_second_step codes.first
    assert_equal "a password and a backup code", last_event.details["with"]
  end

  test "failing to sign in names the account, and nobody as having done it" do
    post signin_path, params: {email_address: @bob.email_address, password: "wrong"}

    assert_equal ["failed to sign in as", nil, "User", @bob.id, "wrong password"],
      [last_event.action, last_event.actor_email, last_event.subject_type, last_event.subject_id, last_event.details["reason"]]

    @bob.enable_totp!
    sign_in_with_second_step "000000"
    assert_equal ["failed to sign in as", "wrong code"], [last_event.action, last_event.details["reason"]]
  end

  # People type their password in the wrong box. Recording it in both cases
  # also keeps the time taken from telling the two apart.
  test "an address no account has is noted, without keeping what was typed" do
    assert_difference -> { AuditEvent.count }, 1 do
      post signin_path, params: {email_address: "hunter2-my-password", password: "wrong"}
    end

    assert_equal "failed to sign in as", last_event.action
    assert_nil last_event.subject_id
    assert_not_includes last_event.attributes.to_json, "hunter2"
  end

  # --- Accounts ----------------------------------------------------------------

  test "resetting a password" do
    post passwords_path, params: {email_address: @bob.email_address}
    assert_equal ["asked for a password reset for", nil, @bob.id], [last_event.action, last_event.actor_email, last_event.subject_id]

    patch password_path(@bob.generate_token_for(:password_reset)), params: {password: "new-password1", password_confirmation: "new-password1"}
    assert_equal ["reset their password", @bob.email_address], [last_event.action, last_event.actor_email]
  end

  test "changes a user makes to their account" do
    sign_in_as(@bob)
    confirm_password

    patch profile_path, params: {user: {password: "new-password1", password_confirmation: "new-password1", current_password: "password"}}
    assert_equal "changed their password", last_event.action

    patch profile_path, params: {user: {email_address: "bob-new@example.com", current_password: "new-password1"}}
    assert_equal ["asked to change their email address", "bob-new@example.com"], [last_event.action, last_event.details["to"]]

    patch email_confirmation_path(@bob.reload.generate_token_for(:email_confirmation))
    assert_equal ["changed their email address", {"from" => "bob@example.com", "to" => "bob-new@example.com"}], [last_event.action, last_event.details]

    app = Application.create!(name: "Files", slug: "files-audit", app_type: "forward_auth", domain_pattern: "files.example.com", active: true)
    grant_everyone_access(app)
    @bob.groups << groups(:everyone) unless @bob.groups.include?(groups(:everyone))
    post api_keys_path, params: {api_key: {name: "backup script", application_id: app.id, group_ids: [groups(:everyone).id]}}
    assert_equal ["created API key", "backup script"], [last_event.action, last_event.subject_label]

    delete api_key_path(@bob.api_keys.sole)
    assert_equal ["revoked API key", "backup script"], [last_event.action, last_event.subject_label]
  end

  test "turning two-factor authentication off" do
    @bob.enable_totp!
    sign_in_as(@bob)

    delete totp_path, params: {password: "password"}

    assert_equal ["turned off two-factor authentication", @bob.email_address], [last_event.action, last_event.actor_email]
  end

  # --- Administration ----------------------------------------------------------

  test "an administrator changing a user, with what changed" do
    sign_in_as_admin
    editors = groups(:editor_group)
    before = @bob.groups.map(&:name)

    patch admin_user_path(@bob), params: {user: {email_address: @bob.email_address, name: "Robert", password: "chosen-by-admin", group_ids: [editors.id]}}

    event = last_event
    assert_equal ["updated user", @admin.email_address, "User", @bob.id, @bob.email_address],
      [event.action, event.actor_email, event.subject_type, event.subject_id, event.subject_label]
    assert_equal [nil, "Robert"], event.details["name"]
    assert_equal({"added" => [editors.name] - before, "removed" => before - [editors.name]}.compact_blank, event.details["groups"])
    assert_equal "changed", event.details["password"]
    assert_not_includes event.details.to_json, "$2a$", "a password's hash is no business of the log's"
  end

  test "what an administrator does to groups and applications" do
    sign_in_as_admin

    post admin_groups_path, params: {group: {name: "auditors", user_ids: [@bob.id]}}
    group = Group.find_by!(name: "auditors")
    assert_equal ["created group", "auditors", {"added" => [@bob.email_address]}], [last_event.action, last_event.subject_label, last_event.details["members"]]

    patch admin_group_path(group), params: {group: {name: "auditors", admin: "1", user_ids: [@bob.id, users(:alice).id]}}
    assert_equal "updated group", last_event.action
    assert_equal [false, true], last_event.details["admin"]
    assert_equal({"added" => [users(:alice).email_address]}, last_event.details["members"])

    delete admin_group_path(group)
    assert_equal ["deleted group", "auditors"], [last_event.action, last_event.subject_label]

    post admin_applications_path, params: {application: {name: "Wiki", slug: "wiki-audit", app_type: "oidc", redirect_uris: "https://wiki.example.com/cb", active: "1"}}
    app = Application.find_by!(slug: "wiki-audit")
    assert_equal ["created application", "Wiki"], [last_event.action, last_event.subject_label]

    post regenerate_credentials_admin_application_path(app)
    assert_equal "regenerated credentials for application", last_event.action
    assert_not_includes AuditEvent.where(subject_type: "Application").map(&:details).to_json, "$2a$"

    patch admin_dynamic_client_registration_path, params: {enabled: "true"}
    assert_equal "enabled dynamic client registration", last_event.action
  end

  test "saving a form without changing anything isn't an event" do
    sign_in_as_admin
    assert_no_difference -> { AuditEvent.count } do
      patch admin_user_path(@bob), params: {user: {email_address: @bob.email_address, group_ids: @bob.group_ids}}
    end
  end

  test "rotating the signing key" do
    OidcSigningKey.rotate!
    assert_equal ["rotated the signing key", "the server's console"], [last_event.action, last_event.actor_email]

    OidcSigningKey.replace!
    assert_equal "replaced the signing key", last_event.action
  end

  # --- Reading it --------------------------------------------------------------

  test "only administrators can read it" do
    sign_in_as(@bob)
    get admin_audit_events_path
    assert_redirected_to root_path
  end

  test "the log, the dashboard and a user's page show what happened" do
    post signin_path, params: {email_address: @bob.email_address, password: "<b>wrong</b>"}
    AuditEvent.record("updated user", subject: users(:alice), actor: @admin, details: {"name" => [nil, "<script>alert(1)</script>"], "groups" => {"added" => ["Editors"]}})
    sign_in_as_admin

    get admin_audit_events_path
    assert_response :success
    assert_select "li", text: /Someone\s+failed to sign in as\s+bob@example.com/
    assert_select "li", text: /two@example.com\s+updated user\s+alice@example.com/
    assert_match "Groups: added Editors", response.body
    assert_no_match "<script>alert(1)", response.body

    get admin_audit_events_path, params: {kind: "sign-ins"}
    assert_no_match "updated user", response.body

    get admin_root_path
    assert_select "li", text: /failed to sign in as\s+bob@example.com/

    get admin_user_path(@bob)
    assert_select "li", text: /failed to sign in as\s+bob@example.com/
    assert_no_match "updated user", response.body
  end

  test "older events are a page away" do
    sign_in_as_admin
    (AuditEvent::PAGE + 1).times { |n| AuditEvent.record("created group", actor: @admin, label: "group number #{n}.") }

    get admin_audit_events_path
    assert_no_match "group number 0.", response.body
    get css_select("a[rel=next]").first["href"]
    assert_match "group number 0.", response.body
    assert_no_match "group number #{AuditEvent::PAGE}.", response.body
  end

  private

  def last_event = AuditEvent.order(:id).last

  def sign_in_as_admin
    sign_in_as(@admin)
    confirm_password
  end

  def sign_in_with_second_step(code)
    post signin_path, params: {email_address: @bob.email_address, password: "password"}
    post totp_verification_path, params: {code: code}
  end
end
