require "test_helper"

# While dynamic registration is on, anyone can register an app and name any
# site as its own. Until an administrator approves it, by giving it a group,
# Clinch must not send browsers there: a link to Clinch would end up at a site
# of a stranger's choosing.
class SelfRegisteredAppRedirectsTest < ActionDispatch::IntegrationTest
  ELSEWHERE = "https://elsewhere.example.net/callback"

  setup do
    Setting.set(Application::DCR_SETTING_KEY, true)
    post "/oauth/register", params: {client_name: "Your Bank", redirect_uris: [ELSEWHERE], token_endpoint_auth_method: "none"}.to_json,
      headers: {"Content-Type" => "application/json"}
    assert_response :created
    @application = Application.find_by!(client_id: response.parsed_body["client_id"])
  end

  {
    "a silent check" => {prompt: "none"},
    "a missing code_challenge" => {code_challenge: nil},
    "an unknown response_type" => {response_type: "token"},
    "a request object" => {request: "x"}
  }.each do |name, params|
    test "#{name} is refused on the page until the app is approved, then at the app" do
      authorize(**params)
      assert_response :bad_request
      assert_nil response.location
      assert_match(/no administrator has approved/, response.body)

      approve
      authorize(**params)
      assert_response :redirect
      assert response.location.start_with?("#{ELSEWHERE}?error="), response.location
    end
  end

  test "the page says what was wrong, for whoever is setting the app up" do
    authorize(code_challenge: nil)

    assert_match(/PKCE is required/, response.body)
    assert_match(/invalid_request/, response.body)
  end

  test "signing out goes there only once the app is approved" do
    get "/logout", params: {client_id: @application.client_id, post_logout_redirect_uri: ELSEWHERE}
    assert_redirected_to root_path

    approve
    get "/logout", params: {client_id: @application.client_id, post_logout_redirect_uri: ELSEWHERE}
    assert_redirected_to ELSEWHERE
  end

  test "refusing consent stays on the page if approval was withdrawn meanwhile" do
    approve
    sign_in_as(users(:bob))
    authorize
    assert_response :success
    request = consent_request

    @application.allowed_groups.clear
    post "/oauth/authorize/consent", params: {consent_request: request, deny: "1"}

    assert_response :bad_request
    assert_nil response.location
  end

  test "an app an administrator made is told of errors before it has a group" do
    app = Application.create!(name: "Ours", slug: "ours", app_type: "oidc", active: true, redirect_uris: ["https://ours.example.com/callback"].to_json)

    get "/oauth/authorize", params: {client_id: app.client_id, redirect_uri: "https://ours.example.com/callback", response_type: "code", scope: "openid", prompt: "none"}

    assert_response :redirect
    assert response.location.start_with?("https://ours.example.com/callback?error="), response.location
  end

  private

  def approve = grant_everyone_access(@application)

  def authorize(**extra)
    get "/oauth/authorize", params: {client_id: @application.client_id, redirect_uri: ELSEWHERE, response_type: "code", scope: "openid",
                                     code_challenge: "a" * 43, code_challenge_method: "S256", **extra}.compact
  end
end
