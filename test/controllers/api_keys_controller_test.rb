require "test_helper"

class ApiKeysControllerTest < ActionDispatch::IntegrationTest
  setup do
    @user = users(:alice) # in everyone and the admin group
    @app = grant_everyone_access(Application.create!(name: "Tuber", slug: "tuber-keys",
      app_type: "forward_auth", domain_pattern: "tuber.example.com", active: true))
    sign_in_as(@user)
    confirm_password
  end

  teardown do
    Current.session = nil
  end

  test "the new key form offers the user's own groups" do
    get new_api_key_path

    assert_response :success
    assert_select "input[type=checkbox][name='api_key[group_ids][]'][value=?]", groups(:everyone).id.to_s
    assert_select "input[type=checkbox][name='api_key[group_ids][]'][value=?]", groups(:admin_group).id.to_s
    assert_select "input[type=checkbox][name='api_key[group_ids][]'][value=?]", groups(:editor_group).id.to_s, count: 0
  end

  test "a key is made with the groups ticked" do
    assert_difference -> { ApiKey.count } do
      post api_keys_path, params: {api_key: {name: "Worker", application_id: @app.id, group_ids: ["", groups(:everyone).id]}}
    end

    key = ApiKey.last
    assert_redirected_to api_key_path(key)
    assert_not key.all_groups?
    assert_equal [groups(:everyone)], key.groups.to_a
  end

  test "a key with no groups ticked is refused" do
    assert_no_difference -> { ApiKey.count } do
      post api_keys_path, params: {api_key: {name: "Nothing", application_id: @app.id, group_ids: [""]}}
    end

    assert_response :unprocessable_entity
    assert_match "must include at least one of your groups", response.body
  end

  test "a key can't be given a group its owner isn't in" do
    assert_no_difference -> { ApiKey.count } do
      post api_keys_path, params: {api_key: {name: "Sneaky", application_id: @app.id,
                                             group_ids: [groups(:everyone).id, groups(:editor_group).id]}}
    end

    assert_response :unprocessable_entity
  end

  # --- Editing ------------------------------------------------------------

  test "the list links each key to its page, and offers Edit only for live ones" do
    live = @user.api_keys.create!(name: "Live", application: @app, groups: [groups(:everyone)])
    gone = @user.api_keys.create!(name: "Gone", application: @app, groups: [groups(:everyone)])
    gone.revoke!

    get api_keys_path

    assert_response :success
    assert_select "a[href=?]", api_key_path(live)
    assert_select "a[href=?]", edit_api_key_path(live)
    assert_select "a[href=?]", edit_api_key_path(gone), count: 0
  end

  test "the edit form ticks the key's groups" do
    key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])

    get edit_api_key_path(key)

    assert_response :success
    assert_select "input[type=checkbox][value=?][checked]", groups(:everyone).id.to_s
    assert_select "input[type=checkbox][value=?]:not([checked])", groups(:admin_group).id.to_s
  end

  test "the edit form for an all-groups key ticks every group and says what saving does" do
    key = @user.api_keys.create!(name: "Legacy", application: @app, all_groups: true)

    get edit_api_key_path(key)

    assert_select "input[type=checkbox][value=?][checked]", groups(:everyone).id.to_s
    assert_select "input[type=checkbox][value=?][checked]", groups(:admin_group).id.to_s
    assert_match "Once saved, it carries only the groups ticked below", response.body
  end

  test "adding a group updates the key, records it and emails the owner" do
    key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])

    assert_enqueued_email_with SecurityMailer, :api_key_updated, params: nil, args: ->(args) { args[1][:changes]["groups"] == [["everyone"], [groups(:admin_group).name, "everyone"].sort] } do
      patch api_key_path(key), params: {api_key: {name: "Worker", group_ids: [groups(:everyone).id, groups(:admin_group).id]}}
    end

    assert_redirected_to api_key_path(key)
    assert_includes key.reload.groups, groups(:admin_group)
    assert_equal @user.email_address, key.events.last.actor_email
  end

  test "an edit that isn't allowed changes nothing and emails no one" do
    key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])

    assert_no_enqueued_emails do
      patch api_key_path(key), params: {api_key: {name: "Worker", group_ids: [""]}}
    end

    assert_response :unprocessable_entity
    assert_equal [groups(:everyone)], key.reload.groups.to_a
  end

  test "saving with nothing changed emails no one" do
    key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])

    assert_no_enqueued_emails do
      patch api_key_path(key), params: {api_key: {name: "Worker", group_ids: [groups(:everyone).id]}}
    end
    assert_redirected_to api_key_path(key)
  end

  test "an edit can't move a key to another application" do
    key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])
    other = grant_everyone_access(Application.create!(name: "Other", slug: "other-keys",
      app_type: "forward_auth", domain_pattern: "other.example.com", active: true))

    patch api_key_path(key), params: {api_key: {name: "Worker", application_id: other.id, group_ids: [groups(:everyone).id]}}

    assert_equal @app, key.reload.application
  end

  test "a revoked key can't be edited" do
    key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])
    key.revoke!

    patch api_key_path(key), params: {api_key: {name: "Revived", group_ids: [groups(:everyone).id]}}

    assert_redirected_to api_key_path(key)
    assert_equal "Worker", key.reload.name
  end

  test "editing asks for the password again once it's stale" do
    key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])
    travel RecentAuthentication::REAUTHENTICATION_WINDOW + 1.minute do
      patch api_key_path(key), params: {api_key: {name: "Worker", group_ids: [groups(:everyone).id, groups(:admin_group).id]}}
      assert_redirected_to "/reauthenticate"
    end
    assert_equal [groups(:everyone)], key.reload.groups.to_a
  end

  test "the key's page shows its history" do
    key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])
    patch api_key_path(key), params: {api_key: {name: "Worker", group_ids: [groups(:everyone).id, groups(:admin_group).id]}}

    get api_key_path(key)

    assert_response :success
    assert_match "Created, for Tuber, carrying everyone.", response.body
    assert_match "Groups added: #{groups(:admin_group).name}.", response.body
  end

  test "revoking records it, and revoking twice does nothing more" do
    key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])

    delete api_key_path(key)
    assert_equal "revoked", key.events.last.action

    assert_no_difference -> { key.events.count } do
      assert_no_enqueued_emails { delete api_key_path(key) }
    end
  end
end
