require "test_helper"

# prompt=login and max_age ask for a fresh sign-in. Someone signed out used to
# sign in, have that session thrown away, and be told to sign in again; and
# anyone signed in was signed out of every app the moment such a request
# arrived, whether or not they went on with it.
class OidcReauthenticationTest < ActionDispatch::IntegrationTest
  setup do
    @user = users(:alice)
    @application = applications(:kavita_app)
    grant_everyone_access(@application)
    OidcUserConsent.record!(user: @user, application: @application, scopes: %w[openid])
  end

  {"prompt=login" => {prompt: "login"}, "max_age=0" => {max_age: "0"}}.each do |name, params|
    test "#{name} signs in someone signed out once, not twice" do
      authorize(**params)
      assert_redirected_to signin_path

      sign_in
      follow_redirect!

      assert_code_issued
    end

    test "#{name} asks someone signed in to sign in again, then accepts it" do
      sign_in
      old = @user.sessions.last

      authorize(**params)
      assert_redirected_to signin_path
      follow_redirect!
      assert_response :success
      assert_select "input[type=password]"

      sign_in
      follow_redirect!

      assert_code_issued
      assert_not Session.exists?(old.id)
      assert_not_equal old.id, @user.sessions.last.id
    end

    test "#{name} doesn't sign anyone out by itself" do
      sign_in

      authorize(**params)

      assert_equal 1, @user.sessions.count
      get root_path
      assert_response :success
    end

    test "#{name} isn't satisfied by the session it was asked to replace" do
      sign_in
      2.times do
        authorize(**params)
        assert_redirected_to signin_path
      end
    end

    test "#{name} asks again the next time" do
      authorize(**params)
      sign_in
      follow_redirect!
      assert_code_issued

      authorize(**params)
      assert_redirected_to signin_path
    end
  end

  test "an app sending someone signed out to sign in isn't shown as an error" do
    authorize
    assert_redirected_to signin_path
    follow_redirect!

    assert_select "[role=alert]", count: 0
    assert_select "p", text: /sign in again/i, count: 0
  end

  test "someone signed in is told why they're asked again, and still is on a reload" do
    sign_in
    get root_path # shows the notice from signing in, so it isn't left over
    authorize(prompt: "login")
    follow_redirect!

    2.times do
      assert_select "[role=alert]", count: 0
      assert_select "p", text: "An app has asked you to sign in again."
      get signin_path
    end
  end

  test "signing in again with an authenticator code works" do
    @user.enable_totp!
    @user.update!(last_otp_at: nil)
    @user.sessions.create!
    sign_in_as(@user)

    authorize(prompt: "login")
    sign_in
    assert_redirected_to totp_verification_path
    follow_redirect!
    assert_response :success

    post totp_verification_path, params: {code: ROTP::TOTP.new(@user.totp_secret).now}
    follow_redirect!

    assert_code_issued
  end

  test "an authorization request sent as a form keeps its parameters through sign-in" do
    post "/oauth/authorize", params: authorize_params(state: "posted")
    assert_redirected_to signin_path

    sign_in
    follow_redirect!

    assert_code_issued(state: "posted")
  end

  private

  def sign_in
    post signin_path, params: {email_address: @user.email_address, password: "password"}
  end

  def authorize(**extra)
    get "/oauth/authorize", params: authorize_params(**extra)
  end

  def authorize_params(**extra)
    {client_id: @application.client_id, redirect_uri: @application.parsed_redirect_uris.first,
     response_type: "code", scope: "openid", state: "s", **extra}
  end

  def assert_code_issued(state: "s")
    assert_response :redirect
    assert response.location.start_with?(@application.parsed_redirect_uris.first), "expected a code, got #{response.location}"
    query = Rack::Utils.parse_query(URI(response.location).query)
    assert query["code"].present?
    assert_equal state, query["state"]
  end
end
