require "test_helper"

module Api
  # /api/verify with an OAuth access token instead of a clk_ API key or a
  # session cookie (ADR 0008): the token must have been minted for the host
  # being reached, and the forward-auth application for that host must accept
  # access tokens.
  class ForwardAuthAccessTokenTest < ActionDispatch::IntegrationTest
    HOST = "tuber.example.com".freeze
    RESOURCE = "https://tuber.example.com".freeze
    DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code".freeze
    CODE_VERIFIER = "forward_auth_device_flow_code_verifier_0123456789".freeze

    setup do
      @group = Group.create!(name: "tuber-users", description: "test")
      @user = User.create!(email_address: "tuber_user@example.com", password: "password123",
        name: "Tuber User", username: "tuberuser")
      @user.groups << @group

      # The CLI's OIDC client: what the token is issued to.
      @cli = Application.create!(name: "Tuber CLI", slug: "tuber-cli", app_type: "oidc",
        is_public_client: true, active: true, allowed_resources: "https://#{HOST}")
      @cli.allowed_groups << @group

      # The forward-auth application the token is used against.
      @tuber = Application.create!(name: "Tuber", slug: "tuber", app_type: "forward_auth",
        domain_pattern: HOST, active: true, accept_access_tokens: true)
      @tuber.allowed_groups << @group
    end

    teardown do
      Current.session = nil
    end

    # --- The device flow, end to end --------------------------------------

    test "a token from the device flow, bound to the host, passes forward auth" do
      post "/oauth/device_authorization", params: {
        client_id: @cli.client_id, scope: "openid email groups", resource: RESOURCE,
        code_challenge: Base64.urlsafe_encode64(Digest::SHA256.digest(CODE_VERIFIER), padding: false),
        code_challenge_method: "S256"
      }
      assert_response :success
      device = JSON.parse(response.body)

      sign_in_as(@user)
      post "/device", params: {user_code: device["user_code"]}
      assert_response :success

      post "/oauth/token", params: {
        grant_type: DEVICE_GRANT, device_code: device["device_code"],
        client_id: @cli.client_id, code_verifier: CODE_VERIFIER
      }
      assert_response :success
      access_token = JSON.parse(response.body)["access_token"]

      verify access_token
      assert_response :ok
      assert_equal @user.email_address, response.headers["x-remote-user"]
      assert_equal %w[everyone tuber-users], response.headers["x-remote-groups"].split(",").sort
    end

    test "a JWT access token is accepted like an opaque one" do
      @cli.update!(access_token_format: "jwt")
      token = issue(scope: "openid email groups")

      verify token.wire_value
      assert_response :ok
      assert_equal @user.email_address, response.headers["x-remote-user"]
    end

    # --- Binding to the host ----------------------------------------------

    test "an application that hasn't opted in refuses access tokens" do
      @tuber.update!(accept_access_tokens: false)

      verify issue.plaintext_token
      assert_refused "Access tokens are not accepted for this domain"
      refute_includes response.headers["www-authenticate"], "resource_metadata"
    end

    test "a token with no resource is refused" do
      verify issue(resource: nil).plaintext_token
      assert_refused "Token not valid for this domain"
    end

    test "a token minted for another resource is refused" do
      verify issue(resource: "https://c2a2.example.com").plaintext_token
      assert_refused "Token not valid for this domain"
    end

    test "a resource with a path names less than the host and is refused" do
      verify issue(resource: "https://tuber.example.com/queue").plaintext_token
      assert_refused "Token not valid for this domain"
    end

    test "a resource that differs only in port is refused" do
      verify issue(resource: "https://tuber.example.com:8443").plaintext_token
      assert_refused "Token not valid for this domain"
    end

    test "a non-default port must match the host's port" do
      @tuber.update!(domain_pattern: "tuber.internal")
      token = issue(resource: "http://tuber.internal:8080").plaintext_token

      verify token, host: "tuber.internal:8080"
      assert_response :ok

      verify token, host: "tuber.internal"
      assert_refused "Token not valid for this domain"

      verify token, host: "tuber.internal:9090"
      assert_refused "Token not valid for this domain"
    end

    test "under a wildcard application a token opens only the host it names" do
      @tuber.update!(domain_pattern: "*.example.com")
      token = issue(resource: "https://a.example.com").plaintext_token

      verify token, host: "a.example.com"
      assert_response :ok

      verify token, host: "b.example.com"
      assert_refused "Token not valid for this domain"
    end

    test "the most specific application decides, so a broader one's opt-in doesn't open it" do
      @tuber.update!(domain_pattern: "*.example.com")
      grafana = Application.create!(name: "Grafana", slug: "grafana", app_type: "forward_auth",
        domain_pattern: "grafana.example.com", active: true)
      grafana.allowed_groups << @group

      verify issue(resource: "https://grafana.example.com").plaintext_token, host: "grafana.example.com"
      assert_refused "Access tokens are not accepted for this domain"
    end

    test "no host is refused" do
      verify issue.plaintext_token, host: nil, headers: {"Host" => ""}
      assert_refused "No host header present"
    end

    # --- The token, and the user behind it --------------------------------

    test "an expired token is refused" do
      token = issue
      token.update_column(:expires_at, 1.minute.ago)

      verify token.plaintext_token
      assert_refused "Invalid or expired token"
    end

    test "a revoked token is refused" do
      token = issue
      token.revoke!

      verify token.plaintext_token
      assert_refused "Invalid or expired token"
    end

    test "an unknown token is refused" do
      verify "not-a-real-token"
      assert_refused "Invalid or expired token"
    end

    test "a token whose client has been disabled is refused" do
      token = issue
      @cli.update!(active: false)

      verify token.plaintext_token
      assert_refused "Invalid or expired token"
    end

    test "a token whose user has left the client's groups is refused" do
      token = issue
      @cli.allowed_groups = [groups(:admin_group)]

      verify token.plaintext_token
      assert_refused "Invalid or expired token"
    end

    test "a token whose consent has been withdrawn is refused" do
      token = issue
      OidcUserConsent.where(user: @user, application: @cli).delete_all

      verify token.plaintext_token
      assert_refused "Invalid or expired token"
    end

    test "a user the application doesn't allow gets a 403 and no identity" do
      token = issue
      @tuber.allowed_groups = [groups(:admin_group)]

      verify token.plaintext_token
      assert_response :forbidden
      assert_nil response.headers["x-remote-user"]
    end

    # --- Scopes decide the headers ----------------------------------------

    test "openid alone authenticates but says nothing about the user" do
      verify issue(scope: "openid").plaintext_token
      assert_response :ok
      %w[x-remote-user x-remote-email x-remote-name x-remote-username x-remote-groups x-remote-admin].each do |header|
        assert_nil response.headers[header], "#{header} needs a scope the token lacks"
      end
    end

    test "email scope sends user and email" do
      verify issue(scope: "openid email").plaintext_token
      assert_response :ok
      assert_equal @user.email_address, response.headers["x-remote-user"]
      assert_equal @user.email_address, response.headers["x-remote-email"]
      assert_nil response.headers["x-remote-groups"]
      assert_nil response.headers["x-remote-name"]
    end

    test "profile scope sends name and username" do
      verify issue(scope: "openid profile").plaintext_token
      assert_response :ok
      assert_equal "Tuber User", response.headers["x-remote-name"]
      assert_equal "tuberuser", response.headers["x-remote-username"]
      assert_nil response.headers["x-remote-user"]
    end

    test "groups scope sends groups and admin" do
      verify issue(scope: "openid groups").plaintext_token
      assert_response :ok
      assert_equal %w[everyone tuber-users], response.headers["x-remote-groups"].split(",").sort
      assert_equal "false", response.headers["x-remote-admin"]
      assert_nil response.headers["x-remote-user"]
    end

    test "the application's own header names are used" do
      @tuber.update!(headers_config: {"user" => "Remote-User", "groups" => "Remote-Groups"})

      verify issue(scope: "openid email groups").plaintext_token
      assert_response :ok
      assert_equal @user.email_address, response.headers["remote-user"]
      assert_equal %w[everyone tuber-users], response.headers["remote-groups"].split(",").sort
    end

    # --- Telling a client where to log in ---------------------------------

    test "a refused token's challenge points at the resource metadata" do
      verify issue(resource: nil).plaintext_token
      assert_equal 'Bearer error="invalid_token", error_description="Token not valid for this domain", ' \
        'resource_metadata="https://tuber.example.com/.well-known/oauth-protected-resource"',
        response.headers["www-authenticate"]
    end

    test "no credential from a non-browser gets a 401 pointing at the resource metadata" do
      get "/api/verify", headers: {"X-Forwarded-Host" => HOST, "Accept" => "*/*"}

      assert_response :unauthorized
      assert_equal 'Bearer resource_metadata="https://tuber.example.com/.well-known/oauth-protected-resource"',
        response.headers["www-authenticate"]
    end

    test "the metadata URL keeps the scheme and port the client used" do
      @tuber.update!(domain_pattern: "tuber.internal")
      get "/api/verify", headers: {
        "X-Forwarded-Host" => "tuber.internal:8080", "X-Forwarded-Proto" => "http", "Accept" => "application/json"
      }

      assert_response :unauthorized
      assert_equal 'Bearer resource_metadata="http://tuber.internal:8080/.well-known/oauth-protected-resource"',
        response.headers["www-authenticate"]
    end

    test "a browser with no session is still sent to sign in" do
      get "/api/verify", headers: {"X-Forwarded-Host" => HOST, "Accept" => "text/html,application/xhtml+xml"}

      assert_response :redirect
      assert_match %r{/signin}, response.location
    end

    test "resource metadata describes the application and where to log in" do
      get "/.well-known/oauth-protected-resource", headers: {"X-Forwarded-Host" => HOST}

      assert_response :ok
      body = JSON.parse(response.body)
      assert_equal RESOURCE, body["resource"]
      assert_equal [OidcJwtService.issuer_url], body["authorization_servers"]
      assert_equal ["header"], body["bearer_methods_supported"]
      assert_includes body["scopes_supported"], "groups"
      assert_equal "Tuber", body["resource_name"]
    end

    test "there is no resource metadata for an application that refuses tokens, or for no application" do
      @tuber.update!(accept_access_tokens: false)
      get "/.well-known/oauth-protected-resource", headers: {"X-Forwarded-Host" => HOST}
      assert_response :not_found

      get "/.well-known/oauth-protected-resource", headers: {"X-Forwarded-Host" => "nothing.example.com"}
      assert_response :not_found
    end

    test "a host that isn't a plain host name is never quoted back" do
      @tuber.update!(domain_pattern: "*.example.com")

      get "/.well-known/oauth-protected-resource", headers: {"X-Forwarded-Host" => 'a"b.example.com'}
      assert_response :not_found

      get "/api/verify", headers: {"X-Forwarded-Host" => 'a"b.example.com', "Accept" => "*/*"}
      assert_equal "Bearer", response.headers["www-authenticate"]
    end

    private

    def issue(scope: "openid email groups", resource: RESOURCE)
      OidcUserConsent.record!(user: @user, application: @cli, scopes: scope.split)
      OidcAccessToken.create!(application: @cli, user: @user, scope: scope, resource: resource)
    end

    def verify(token, host: HOST, headers: {})
      request_headers = {"Authorization" => "Bearer #{token}", "Accept" => "*/*"}
      request_headers["X-Forwarded-Host"] = host if host
      get "/api/verify", headers: request_headers.merge(headers)
    end

    def assert_refused(message)
      assert_response :unauthorized
      assert_equal message, JSON.parse(response.body)["error"]
      assert_match(/\ABearer error="invalid_token"/, response.headers["www-authenticate"])
      assert_nil response.headers["x-remote-user"]
    end
  end
end
