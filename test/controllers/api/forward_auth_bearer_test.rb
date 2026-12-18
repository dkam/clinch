require "test_helper"

module Api
  class ForwardAuthBearerTest < ActionDispatch::IntegrationTest
    setup do
      @user = users(:bob)
      @app = Application.create!(
        name: "WebDAV App",
        slug: "webdav-app",
        app_type: "forward_auth",
        domain_pattern: "webdav.example.com",
        active: true
      )
      grant_everyone_access(@app)
      @api_key = @user.api_keys.create!(name: "Test Key", application: @app, all_groups: true)
      @token = @api_key.plaintext_token
    end

    test "valid bearer token returns 200 with user headers" do
      get "/api/verify", headers: {
        "Authorization" => "Bearer #{@token}",
        "X-Forwarded-Host" => "webdav.example.com"
      }

      assert_response :ok
      assert_equal @user.email_address, response.headers["x-remote-user"]
      assert_equal @user.email_address, response.headers["x-remote-email"]
    end

    test "valid bearer token updates last_used_at" do
      assert_nil @api_key.last_used_at

      get "/api/verify", headers: {
        "Authorization" => "Bearer #{@token}",
        "X-Forwarded-Host" => "webdav.example.com"
      }

      assert_response :ok
      assert @api_key.reload.last_used_at.present?
    end

    test "expired bearer token returns 401 JSON" do
      @api_key.update_column(:expires_at, 1.hour.ago)

      get "/api/verify", headers: {
        "Authorization" => "Bearer #{@token}",
        "X-Forwarded-Host" => "webdav.example.com"
      }

      assert_response :unauthorized
      json = JSON.parse(response.body)
      assert_equal "Invalid or expired API key", json["error"]
    end

    test "revoked bearer token returns 401 JSON" do
      @api_key.revoke!

      get "/api/verify", headers: {
        "Authorization" => "Bearer #{@token}",
        "X-Forwarded-Host" => "webdav.example.com"
      }

      assert_response :unauthorized
      json = JSON.parse(response.body)
      assert_equal "Invalid or expired API key", json["error"]
    end

    test "invalid bearer token returns 401 JSON" do
      get "/api/verify", headers: {
        "Authorization" => "Bearer clk_totally_bogus_token",
        "X-Forwarded-Host" => "webdav.example.com"
      }

      assert_response :unauthorized
      json = JSON.parse(response.body)
      assert_equal "Invalid or expired API key", json["error"]
    end

    test "bearer token for wrong domain returns 401 JSON" do
      get "/api/verify", headers: {
        "Authorization" => "Bearer #{@token}",
        "X-Forwarded-Host" => "other.example.com"
      }

      assert_response :unauthorized
      json = JSON.parse(response.body)
      assert_equal "API key not valid for this domain", json["error"]
    end

    # Deactivation revokes the user's API keys (see
    # User#revoke_sessions_when_deactivated), so the key is rejected as revoked
    # before the active-user check is reached.
    test "bearer token for a wildcard app is refused where a more specific app applies" do
      wildcard = grant_everyone_access(Application.create!(name: "Everything", slug: "everything", app_type: "forward_auth", domain_pattern: "*.example.com", active: true))
      grafana = Application.create!(name: "Grafana", slug: "grafana", app_type: "forward_auth", domain_pattern: "grafana.example.com", active: true)
      grafana.allowed_groups << groups(:admin_group)
      token = @user.api_keys.create!(name: "Everything Key", application: wildcard, all_groups: true).plaintext_token

      get "/api/verify", headers: {
        "Authorization" => "Bearer #{token}",
        "X-Forwarded-Host" => "grafana.example.com"
      }
      assert_response :unauthorized
      assert_equal "API key not valid for this domain", JSON.parse(response.body)["error"]

      get "/api/verify", headers: {
        "Authorization" => "Bearer #{token}",
        "X-Forwarded-Host" => "wiki.example.com"
      }
      assert_response :ok
    end

    test "bearer token for inactive user returns 401 JSON" do
      @user.update!(status: :disabled)

      get "/api/verify", headers: {
        "Authorization" => "Bearer #{@token}",
        "X-Forwarded-Host" => "webdav.example.com"
      }

      assert_response :unauthorized
      json = JSON.parse(response.body)
      assert_equal "Invalid or expired API key", json["error"]
    end

    # Defence in depth: a user deactivated by a path that skips the model callback
    # must still be refused by the controller's own active-user check.
    test "bearer token for inactive user whose key was not revoked returns 401 JSON" do
      @user.update_column(:status, User.statuses[:disabled])

      get "/api/verify", headers: {
        "Authorization" => "Bearer #{@token}",
        "X-Forwarded-Host" => "webdav.example.com"
      }

      assert_response :unauthorized
      json = JSON.parse(response.body)
      assert_equal "User account is not active", json["error"]
    end

    test "bearer token for inactive application returns 401 JSON" do
      @app.update!(active: false)

      get "/api/verify", headers: {
        "Authorization" => "Bearer #{@token}",
        "X-Forwarded-Host" => "webdav.example.com"
      }

      assert_response :unauthorized
      json = JSON.parse(response.body)
      assert_equal "Application is inactive", json["error"]
    end

    test "bearer token returns 401 once user is removed from allowed groups" do
      # App restricted to a specific group; user is a member when the key is made.
      group = Group.create!(name: "webdav-users")
      restricted_app = Application.create!(
        name: "Restricted WebDAV",
        slug: "restricted-webdav",
        app_type: "forward_auth",
        domain_pattern: "restricted.example.com",
        active: true
      )
      restricted_app.allowed_groups << group
      @user.groups << group

      key = @user.api_keys.create!(name: "Restricted Key", application: restricted_app, all_groups: true)
      token = key.plaintext_token

      # Sanity: access works while membership stands.
      get "/api/verify", headers: {
        "Authorization" => "Bearer #{token}",
        "X-Forwarded-Host" => "restricted.example.com"
      }
      assert_response :ok

      # Revoke group membership; the existing key must stop working.
      @user.groups.destroy(group)

      get "/api/verify", headers: {
        "Authorization" => "Bearer #{token}",
        "X-Forwarded-Host" => "restricted.example.com"
      }

      assert_response :unauthorized
      json = JSON.parse(response.body)
      assert_equal "Access denied: insufficient group membership", json["error"]
    end

    test "no bearer token falls through to cookie auth" do
      # No auth header, no session -> should redirect (cookie flow)
      get "/api/verify", headers: {
        "X-Forwarded-Host" => "webdav.example.com"
      }

      assert_response :redirect
      assert_match %r{/signin}, response.location
    end

    test "bearer token does not redirect on failure" do
      get "/api/verify", headers: {
        "Authorization" => "Bearer clk_bad",
        "X-Forwarded-Host" => "webdav.example.com"
      }

      assert_response :unauthorized
      assert_equal "application/json", response.media_type
      # Should NOT be a redirect
      assert_nil response.headers["Location"]
    end

    test "cookie auth still works when no bearer token present" do
      sign_in_to_forward_auth_as(@user, host: "webdav.example.com")

      get "/api/verify", headers: {
        "X-Forwarded-Host" => "webdav.example.com"
      }

      assert_response :ok
      assert_equal @user.email_address, response.headers["x-remote-user"]
    end

    # --- Groups a key carries ---------------------------------------------

    test "a key reports only the groups it carries, and admin by those groups" do
      alice = users(:alice) # in everyone and the admin group
      key = alice.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])

      get "/api/verify", headers: {
        "Authorization" => "Bearer #{key.plaintext_token}",
        "X-Forwarded-Host" => "webdav.example.com"
      }

      assert_response :ok
      assert_equal "everyone", response.headers["x-remote-groups"]
      assert_equal "false", response.headers["x-remote-admin"]
    end

    test "an admin's key that carries the admin group says so" do
      alice = users(:alice)
      key = alice.api_keys.create!(name: "Admin CLI", application: @app, groups: [groups(:everyone), groups(:admin_group)])

      get "/api/verify", headers: {
        "Authorization" => "Bearer #{key.plaintext_token}",
        "X-Forwarded-Host" => "webdav.example.com"
      }

      assert_response :ok
      assert_equal [groups(:admin_group).name, "everyone"].sort, response.headers["x-remote-groups"].split(",").sort
      assert_equal "true", response.headers["x-remote-admin"]
    end

    test "an edit to a key's groups applies on its next request" do
      alice = users(:alice)
      key = alice.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])
      verify = -> {
        get "/api/verify", headers: {"Authorization" => "Bearer #{key.plaintext_token}", "X-Forwarded-Host" => "webdav.example.com"}
        response.headers["x-remote-admin"]
      }

      assert_equal "false", verify.call
      key.update_with_history(name: "Worker", group_ids: [groups(:everyone).id, groups(:admin_group).id])
      assert_equal "true", verify.call
      key.update_with_history(name: "Worker", group_ids: [groups(:everyone).id])
      assert_equal "false", verify.call
    end

    test "a key loses access when its owner leaves the group it relies on" do
      key = @user.api_keys.create!(name: "Worker", application: @app, groups: [groups(:everyone)])
      @user.groups.delete(groups(:everyone))

      get "/api/verify", headers: {
        "Authorization" => "Bearer #{key.plaintext_token}",
        "X-Forwarded-Host" => "webdav.example.com"
      }

      assert_response :unauthorized
      assert_equal "Access denied: insufficient group membership", JSON.parse(response.body)["error"]
    end

    test "a key without the application's group is refused even when its owner has it" do
      @app.allowed_groups = [groups(:editor_group)]
      key = @user.api_keys.create!(name: "Editor", application: @app, groups: [groups(:editor_group)])
      key.api_key_groups.delete_all

      get "/api/verify", headers: {
        "Authorization" => "Bearer #{key.plaintext_token}",
        "X-Forwarded-Host" => "webdav.example.com"
      }

      assert_response :unauthorized
    end

    test "refusals carry a bearer challenge" do
      get "/api/verify", headers: {
        "Authorization" => "Bearer clk_totally_bogus_token",
        "X-Forwarded-Host" => "webdav.example.com"
      }

      assert_equal 'Bearer error="invalid_token", error_description="Invalid or expired API key"',
        response.headers["www-authenticate"]
    end
  end
end
