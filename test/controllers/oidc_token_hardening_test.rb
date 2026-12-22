require "test_helper"

class OidcTokenHardeningTest < ActionDispatch::IntegrationTest
  setup do
    @user = User.create!(email_address: "tokens@example.com", password: "password123", name: "Token User")
    @application = Application.create!(name: "Token App", slug: "token-app", app_type: "oidc",
      redirect_uris: ["https://token.example.com/cb"].to_json, active: true, require_pkce: false, skip_consent: true)
    @secret = @application.generate_new_client_secret!
    @application.save!
    @group = Group.create!(name: "token users")
    @group.users << @user
    @application.allowed_groups << @group
    sign_in_as(@user)
  end

  test "a user removed from an app's groups is cut off at userinfo and introspection" do
    tokens = exchange(authorize)
    assert_equal 200, userinfo(tokens)
    assert introspect(tokens)["active"]

    @group.users.delete(@user)

    assert_equal 401, userinfo(tokens)
    assert_equal({"active" => false}, introspect(tokens))
  end

  test "a code_verifier for a code with no challenge is refused" do
    # The client sent a challenge, or it wouldn't have a verifier, so something
    # on the way took it off the request.
    code = authorize

    post "/oauth/token", params: token_params(code: code, code_verifier: "a" * 43)

    assert_response :bad_request
    assert_equal "invalid_grant", response.parsed_body["error"]
  end

  test "a link can't change what an app is told on its next refresh" do
    tokens = exchange(authorize(scope: "openid email"))
    assert_equal @user.email_address, id_token(tokens)["email"]

    authorize(scope: "openid email", claims: {id_token: {sub: nil}, userinfo: {sub: nil}}.to_json)

    assert_equal 200, userinfo(tokens)
    assert_equal @user.email_address, response.parsed_body["email"]
    refreshed = refresh(tokens)
    assert_equal @user.email_address, id_token(refreshed)["email"]
    assert_equal @user.email_address, id_token(refresh(refreshed))["email"]
  end

  test "claims asked for with the original request still apply after a refresh" do
    tokens = exchange(authorize(scope: "openid email profile", claims: {id_token: {email: nil}, userinfo: {email: nil}}.to_json))
    refreshed = refresh(tokens)

    [tokens, refreshed].each do |issued|
      assert_equal @user.email_address, id_token(issued)["email"]
      assert_nil id_token(issued)["name"]
      userinfo(issued)
      assert_nil response.parsed_body["name"]
    end
  end

  test "revoking a token works whatever its hint says" do
    {"refresh_token" => "access_token", "access_token" => "refresh_token"}.each do |kind, hint|
      tokens = exchange(authorize)
      post "/oauth/revoke", params: {token: tokens[kind], token_type_hint: hint, client_id: @application.client_id, client_secret: @secret}
      assert_response :success

      record = (kind == "refresh_token") ? OidcRefreshToken.find_by_token(tokens[kind]) : OidcAccessToken.find_by_token(tokens[kind])
      assert record.revoked?, "#{kind} hinted as #{hint}"
    end
  end

  test "claims that aren't objects are refused, not stored" do
    authorize(claims: {id_token: "x", userinfo: "x"}.to_json)

    assert_match "error=invalid_request", response.location
    assert_equal 0, OidcAuthorizationCode.where(application: @application).count
  end

  test "a rotated refresh token is remembered for as long as it could be replayed" do
    @application.update!(refresh_token_ttl: 90.days.to_i)
    tokens = exchange(authorize)
    refreshed = refresh(tokens)

    travel 40.days do
      OidcTokenCleanupJob.new.perform
      refresh(tokens)

      assert_response :bad_request
      assert OidcRefreshToken.find_by_token(refreshed["refresh_token"]).revoked?, "reuse of the old token should have ended its family"
    end
  end

  test "approving one app's consent page can't approve another app" do
    @application.update!(skip_consent: false)
    other = Application.create!(name: "Other App", slug: "other-token-app", app_type: "oidc",
      redirect_uris: ["https://other.example.com/cb"].to_json, active: true, require_pkce: false)
    other.allowed_groups << @group

    get_authorize
    first_page = consent_request
    get_authorize(client_id: other.client_id, redirect_uri: "https://other.example.com/cb")

    post "/oauth/authorize/consent", params: {consent_request: first_page}

    assert response.location.start_with?("https://token.example.com/cb?"), response.location
    assert_not OidcUserConsent.exists?(user: @user, application: other)
  end

  test "a consent answer needs a consent page shown to this session" do
    @application.update!(skip_consent: false)
    get_authorize
    page = consent_request

    [nil, "forged", page.reverse].each do |value|
      post "/oauth/authorize/consent", params: {consent_request: value}
      assert_redirected_to root_path
    end

    sign_in_as(User.create!(email_address: "someone-else@example.com", password: "password123"))
    post "/oauth/authorize/consent", params: {consent_request: page}
    assert_redirected_to root_path
    assert_equal 0, OidcUserConsent.where(application: @application).count
  end

  test "a user who lost access while the consent page was open can't approve it" do
    @application.update!(skip_consent: false)
    get_authorize
    page = consent_request
    @group.users.delete(@user)

    post "/oauth/authorize/consent", params: {consent_request: page}

    assert_response :forbidden
    assert_equal 0, OidcUserConsent.where(application: @application).count
  end

  private

  def get_authorize(**extra)
    get "/oauth/authorize", params: {client_id: @application.client_id, redirect_uri: "https://token.example.com/cb",
                                     response_type: "code", scope: "openid", **extra}
  end

  def authorize(**extra)
    get_authorize(**extra)
    Rack::Utils.parse_query(URI(response.location).query)["code"]
  end

  def token_params(**extra)
    {grant_type: "authorization_code", redirect_uri: "https://token.example.com/cb", client_id: @application.client_id, client_secret: @secret, **extra}
  end

  def exchange(code)
    post "/oauth/token", params: token_params(code: code)
    assert_response :success
    response.parsed_body
  end

  def refresh(tokens)
    post "/oauth/token", params: {grant_type: "refresh_token", refresh_token: tokens["refresh_token"], client_id: @application.client_id, client_secret: @secret}
    response.parsed_body
  end

  def id_token(tokens) = OidcJwtService.decode_id_token(tokens["id_token"]).first

  def userinfo(tokens)
    get "/oauth/userinfo", headers: {"Authorization" => "Bearer #{tokens["access_token"]}"}
    response.status
  end

  def introspect(tokens)
    post "/oauth/introspect", params: {token: tokens["access_token"], client_id: @application.client_id, client_secret: @secret}
    response.parsed_body
  end
end
