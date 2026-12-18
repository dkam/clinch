require "test_helper"

class ApiKeyTest < ActiveSupport::TestCase
  setup do
    @user = users(:bob)
    @app = Application.create!(
      name: "WebDAV",
      slug: "webdav",
      app_type: "forward_auth",
      domain_pattern: "webdav.example.com",
      active: true
    )
    @app.allowed_groups << groups(:everyone)
  end

  test "generates clk_ prefixed token on create" do
    key = @user.api_keys.create!(name: "Test Key", application: @app, all_groups: true)
    assert key.plaintext_token.start_with?("clk_")
    assert key.token_hmac.present?
  end

  test "find_by_token looks up via HMAC" do
    key = @user.api_keys.create!(name: "Test Key", application: @app, all_groups: true)
    found = ApiKey.find_by_token(key.plaintext_token)
    assert_equal key.id, found.id
  end

  test "find_by_token returns nil for invalid token" do
    assert_nil ApiKey.find_by_token("clk_bogus")
    assert_nil ApiKey.find_by_token("")
    assert_nil ApiKey.find_by_token(nil)
  end

  test "active scope excludes revoked and expired keys" do
    active_key = @user.api_keys.create!(name: "Active", application: @app, all_groups: true)
    revoked_key = @user.api_keys.create!(name: "Revoked", application: @app, all_groups: true)
    revoked_key.revoke!
    expired_key = @user.api_keys.create!(name: "Expired", application: @app, expires_at: 1.day.ago, all_groups: true)

    active_keys = @user.api_keys.active
    assert_includes active_keys, active_key
    assert_not_includes active_keys, revoked_key
    assert_not_includes active_keys, expired_key
  end

  test "active? expired? revoked? methods" do
    key = @user.api_keys.create!(name: "Test", application: @app, all_groups: true)
    assert key.active?
    assert_not key.expired?
    assert_not key.revoked?

    key.revoke!
    assert_not key.active?
    assert key.revoked?

    key2 = @user.api_keys.create!(name: "Expiring", application: @app, expires_at: 1.hour.ago, all_groups: true)
    assert_not key2.active?
    assert key2.expired?
  end

  test "nil expires_at means never expires" do
    key = @user.api_keys.create!(name: "No Expiry", application: @app, expires_at: nil, all_groups: true)
    assert_not key.expired?
    assert key.active?
  end

  test "touch_last_used! updates timestamp" do
    key = @user.api_keys.create!(name: "Test", application: @app, all_groups: true)
    assert_nil key.last_used_at
    key.touch_last_used!
    assert key.reload.last_used_at.present?
  end

  test "validates application must be forward_auth" do
    oidc_app = applications(:kavita_app)
    key = @user.api_keys.build(name: "Bad", application: oidc_app, all_groups: true)
    assert_not key.valid?
    assert_includes key.errors[:application], "must be a forward auth application"
  end

  test "validates user must have access to application" do
    # Restrict the app to admin_group only — bob is not in admin_group.
    @app.allowed_groups = [groups(:admin_group)]
    key = @user.api_keys.build(name: "No Access", application: @app, all_groups: true)
    assert_not key.valid?
    assert_includes key.errors[:user], "does not have access to this application"
  end

  # --- Groups a key carries ----------------------------------------------

  test "a new key must name at least one group" do
    key = @user.api_keys.build(name: "No Groups", application: @app)
    assert_not key.valid?
    assert_includes key.errors[:groups], "must include at least one of your groups"
  end

  test "a key can't carry a group its owner isn't in" do
    key = @user.api_keys.build(name: "Stolen", application: @app, groups: [groups(:everyone), groups(:admin_group)])
    assert_not key.valid?
    assert_includes key.errors[:groups], "must be groups you belong to"
  end

  test "a key's groups must give access to its application" do
    @app.allowed_groups = [groups(:editor_group)]
    key = @user.api_keys.build(name: "Wrong Groups", application: @app, groups: [groups(:everyone)])
    assert_not key.valid?
    assert_includes key.errors[:groups], "you chose don't give access to this application"
  end

  test "a key carries the groups chosen, less any its owner has left" do
    key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone), groups(:editor_group)])
    assert_equal [groups(:editor_group), groups(:everyone)].sort_by(&:id), key.effective_groups.sort_by(&:id)

    @user.groups.delete(groups(:editor_group))
    assert_equal [groups(:everyone)], key.reload.effective_groups
  end

  test "an all-groups key carries groups its owner joins later" do
    key = @user.api_keys.create!(name: "Legacy", application: @app, all_groups: true)
    @user.groups << groups(:admin_group)
    assert_includes key.reload.effective_groups, groups(:admin_group)
  end

  test "a key can still be revoked after its owner loses access" do
    key = @user.api_keys.create!(name: "Revocable", application: @app, groups: [groups(:everyone)])
    @app.allowed_groups = [groups(:admin_group)]

    assert_nothing_raised { key.revoke! }
    assert key.reload.revoked?
  end

  test "a key can still be revoked after its application stops being forward auth" do
    key = @user.api_keys.create!(name: "Revocable", application: @app, groups: [groups(:everyone)])
    @app.update_columns(app_type: "oidc")

    assert_nothing_raised { key.reload.revoke! }
    assert key.reload.revoked?
  end

  # --- Editing, and the history it leaves --------------------------------

  test "making a key records it, with its groups" do
    key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])

    event = key.events.sole
    assert_equal "created", event.action
    assert_equal({"name" => "Worker", "application" => "WebDAV", "groups" => ["everyone"]}, event.details)
  end

  test "adding a group returns the change and records who made it and from where" do
    key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])
    key.event_context = {actor: @user, ip: "203.0.113.9", user_agent: "Test"}

    changes = key.update_with_history(name: "Worker", group_ids: [groups(:everyone).id, groups(:editor_group).id])

    assert_equal({"groups" => [["everyone"], [groups(:editor_group).name, "everyone"].sort]}, changes)
    assert_equal [groups(:editor_group), groups(:everyone)].sort_by(&:id), key.reload.groups.sort_by(&:id)
    event = key.events.last
    assert_equal "updated", event.action
    assert_equal @user.email_address, event.actor_email
    assert_equal "203.0.113.9", event.ip_address
    assert_equal ["Groups added: #{groups(:editor_group).name}."], event.description
  end

  test "removing a group and renaming are recorded together" do
    key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone), groups(:editor_group)])

    changes = key.update_with_history(name: "Builder", group_ids: [groups(:everyone).id])

    assert_equal ["Worker", "Builder"], changes["name"]
    assert_equal ["Renamed from “Worker” to “Builder”.", "Groups removed: #{groups(:editor_group).name}."], key.events.last.description
  end

  test "saving with nothing changed records nothing" do
    key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])

    assert_no_difference -> { key.events.count } do
      assert_equal({}, key.update_with_history(name: "Worker", group_ids: [groups(:everyone).id]))
    end
  end

  test "a change that isn't allowed is rolled back and records nothing" do
    key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])

    assert_no_difference -> { key.events.count } do
      assert_nil key.update_with_history(name: "Worker", group_ids: [])
      assert_includes key.errors[:groups], "must include at least one of your groups"

      assert_nil key.update_with_history(name: "Worker", group_ids: [groups(:everyone).id, groups(:admin_group).id])
      assert_includes key.errors[:groups], "must be groups you belong to"
    end
    assert_equal [groups(:everyone)], ApiKey.find(key.id).groups.to_a
  end

  test "editing an all-groups key makes it carry only the groups chosen" do
    key = @user.api_keys.create!(name: "Legacy", application: @app, all_groups: true)

    changes = key.update_with_history(name: "Legacy", group_ids: [groups(:everyone).id])

    assert_equal ["all", ["everyone"]], changes["groups"]
    assert_not key.reload.all_groups?
    assert_equal ["Groups changed from all of the owner's groups to only: everyone."], key.events.last.description
  end

  test "revoking a key records it" do
    key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])
    key.revoke!

    assert_equal %w[created revoked], key.events.map(&:action)
  end

  test "deactivating the owner records each key's revocation" do
    key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])
    @user.update!(status: :disabled)

    event = key.events.last
    assert_equal "revoked", event.action
    assert_equal ["Revoked when the account was deactivated."], event.description
  end

  test "history can't be rewritten" do
    key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])

    assert_raises(ActiveRecord::ReadOnlyRecord) { key.events.first.update!(action: "revoked") }
  end

  test "validates name presence" do
    key = @user.api_keys.build(name: "", application: @app, all_groups: true)
    assert_not key.valid?
    assert_includes key.errors[:name], "can't be blank"
  end
end
