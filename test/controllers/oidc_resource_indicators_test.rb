require "test_helper"

# RFC 8707 Resource Indicators: a client names the target resource server via the
# `resource` parameter; clinch binds it to the token as `aud` and reports it at
# introspection. A client may only name the resources an administrator has
# listed for it, and the user is told which.
class OidcResourceIndicatorsTest < ActionDispatch::IntegrationTest
  DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code".freeze
  RESOURCE = "https://c2a2.example.com".freeze
  # RFC 7636 Appendix B example PKCE pair.
  PKCE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".freeze
  PKCE_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".freeze

  def setup
    @group = Group.create!(name: "resource-testers", description: "test")
    @user = User.create!(email_address: "resource_test@example.com", password: "password123")
    @user.groups << @group

    @cli = Application.create!(name: "Resource CLI", slug: "resource-cli", app_type: "oidc", is_public_client: true, active: true,
      allowed_resources: RESOURCE)
    @cli.allowed_groups << @group

    @web = Application.create!(name: "Resource Web", slug: "resource-web", app_type: "oidc",
      is_public_client: true, active: true, skip_consent: true, allowed_resources: RESOURCE, redirect_uris: ["https://app.example.com/cb"].to_json)
    @web.allowed_groups << @group

    @resource_secret = "resource-server-secret-value-abcdefghij"
    # The resource server is registered to serve RESOURCE, so it is authorized to
    # introspect tokens bound to it (see OidcController#caller_may_introspect?).
    @resource = Application.create!(name: "Resource RS", slug: "resource-rs2", app_type: "oidc",
      client_secret: @resource_secret, active: true, resource_identifiers: [RESOURCE].to_json)
    @resource.allowed_groups << @group
  end

  def teardown
    Current.session = nil
    [@cli, @web, @resource].each do |app|
      OidcRefreshToken.where(application: app).delete_all
      OidcAccessToken.where(application: app).delete_all
      OidcDeviceCode.where(application: app).delete_all
      OidcAuthorizationCode.where(application: app).delete_all
      OidcUserConsent.where(application: app).delete_all
    end
  end

  # --- Authorization code flow ----------------------------------------------

  test "authorize binds the resource so introspection reports it as aud" do
    sign_in_as(@user)
    get "/oauth/authorize", params: {
      response_type: "code", client_id: @web.client_id,
      redirect_uri: "https://app.example.com/cb", scope: "openid",
      code_challenge: PKCE_CHALLENGE, code_challenge_method: "S256",
      resource: RESOURCE
    }
    assert_response :redirect
    code = Rack::Utils.parse_query(URI(@response.location).query)["code"]
    assert code.present?

    post "/oauth/token", params: {
      grant_type: "authorization_code", code: code,
      redirect_uri: "https://app.example.com/cb",
      client_id: @web.client_id, code_verifier: PKCE_VERIFIER
    }
    assert_response :success
    tokens = JSON.parse(@response.body)

    assert_equal RESOURCE, introspect(tokens["access_token"])["aud"]

    # The bound audience survives refresh rotation.
    post "/oauth/token", params: {grant_type: "refresh_token", refresh_token: tokens["refresh_token"], client_id: @web.client_id}
    assert_response :success
    rotated = JSON.parse(@response.body)
    assert_equal RESOURCE, introspect(rotated["access_token"])["aud"]
  end

  test "authorize rejects an invalid resource with invalid_target" do
    sign_in_as(@user)
    get "/oauth/authorize", params: {
      response_type: "code", client_id: @web.client_id,
      redirect_uri: "https://app.example.com/cb", scope: "openid",
      resource: "https://c2a2.example.com/path#frag"
    }
    assert_response :redirect
    assert_includes @response.location, "error=invalid_target"
  end

  # --- Device flow -----------------------------------------------------------

  test "device flow binds the resource to the issued token" do
    post "/oauth/device_authorization", params: {
      client_id: @cli.client_id, scope: "openid", resource: RESOURCE,
      code_challenge: PKCE_CHALLENGE, code_challenge_method: "S256"
    }
    assert_response :success
    auth = JSON.parse(@response.body)

    dc = OidcDeviceCode.find_by_user_code(auth["user_code"])
    assert_equal RESOURCE, dc.resource

    OidcUserConsent.create!(user: @user, application: @cli, scopes_granted: "openid", granted_at: Time.current)
    dc.approve!(user: @user, acr: "1", auth_time: Time.current.to_i)

    post "/oauth/token", params: {grant_type: DEVICE_GRANT, device_code: auth["device_code"], client_id: @cli.client_id, code_verifier: PKCE_VERIFIER}
    assert_response :success
    access = JSON.parse(@response.body)["access_token"]

    assert_equal RESOURCE, introspect(access)["aud"]
  end

  test "device_authorization rejects an invalid resource" do
    post "/oauth/device_authorization", params: {
      client_id: @cli.client_id, resource: "not-an-absolute-uri",
      code_challenge: PKCE_CHALLENGE, code_challenge_method: "S256"
    }
    assert_response :bad_request
    assert_equal "invalid_target", JSON.parse(@response.body)["error"]
  end

  # --- Which resources a client may name -------------------------------------

  test "a client can't name a resource it isn't allowed, in either flow" do
    other = "https://grafana.example.com"

    post "/oauth/device_authorization", params: {
      client_id: @cli.client_id, scope: "openid", resource: other,
      code_challenge: PKCE_CHALLENGE, code_challenge_method: "S256"
    }
    assert_response :bad_request
    assert_equal "invalid_target", response.parsed_body["error"]

    sign_in_as(@user)
    assert_no_difference "OidcAuthorizationCode.count" do
      authorize(resource: other)
    end
    assert_equal "invalid_target", callback_params["error"]
  end

  test "a user who has consented is asked again, by name, about a resource they haven't been told of" do
    @web.update!(skip_consent: false)
    sign_in_as(@user)
    authorize
    post "/oauth/authorize/consent", params: {consent_request: consent_request}
    assert callback_params["code"].present?

    authorize(resource: RESOURCE, prompt: "none")
    assert_equal "consent_required", callback_params["error"]

    authorize(resource: RESOURCE)
    assert_response :success
    assert_match RESOURCE, response.body
    post "/oauth/authorize/consent", params: {consent_request: consent_request}

    authorize(resource: RESOURCE, prompt: "none")
    assert callback_params["code"].present?
  end

  test "the device approval page names the resource, and approving remembers it" do
    post "/oauth/device_authorization", params: {
      client_id: @cli.client_id, scope: "openid", resource: RESOURCE,
      code_challenge: PKCE_CHALLENGE, code_challenge_method: "S256"
    }
    code = response.parsed_body["user_code"]
    sign_in_as(@user)

    get "/device", params: {user_code: code}
    assert_match RESOURCE, response.body

    post "/device", params: {user_code: code}
    assert OidcUserConsent.find_by!(user: @user, application: @cli).covers_resource?(RESOURCE)
  end

  test "a resource taken off the list can't be renewed" do
    OidcUserConsent.record!(user: @user, application: @cli, scopes: %w[openid], resource: RESOURCE)
    access = OidcAccessToken.create!(application: @cli, user: @user, scope: "openid", resource: RESOURCE)
    refresh = OidcRefreshToken.create!(application: @cli, user: @user, oidc_access_token: access, scope: "openid", resource: RESOURCE)
    @cli.update!(allowed_resources: "")

    post "/oauth/token", params: {grant_type: "refresh_token", refresh_token: refresh.token, client_id: @cli.client_id}
    assert_response :bad_request
    assert_equal "invalid_target", response.parsed_body["error"]
    assert_not refresh.reload.revoked?
  end

  # --- Fallback --------------------------------------------------------------

  test "introspection aud falls back to the client when no resource was bound" do
    # A confidential client introspecting its own unbound token (no RFC 8707
    # resource) sees aud fall back to the client_id.
    OidcUserConsent.record!(user: @user, application: @resource, scopes: %w[openid])
    token = OidcAccessToken.create!(application: @resource, user: @user, scope: "openid")
    assert_equal @resource.client_id, introspect(token.plaintext_token)["aud"]
  end

  private

  def authorize(**extra)
    get "/oauth/authorize", params: {
      response_type: "code", client_id: @web.client_id,
      redirect_uri: "https://app.example.com/cb", scope: "openid",
      code_challenge: PKCE_CHALLENGE, code_challenge_method: "S256"
    }.merge(extra)
  end

  def callback_params
    Rack::Utils.parse_query(URI(response.location).query)
  end

  def introspect(token)
    post "/oauth/introspect", params: {token: token, client_id: @resource.client_id, client_secret: @resource_secret}
    JSON.parse(@response.body)
  end
end
