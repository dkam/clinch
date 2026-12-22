require "test_helper"

# A password form the browser submits itself can be sent again while the app
# the first one went to is still loading. test/system/password_sign_in_test.rb
# covers getting to the app at all.
class PasswordSignInFlowTest < ActionDispatch::IntegrationTest
  setup do
    @user = users(:alice)
    @application = applications(:kavita_app)
    grant_everyone_access(@application)
  end

  test "sending the password again goes where the first one went, in the same session" do
    get "/oauth/authorize", params: {client_id: @application.client_id, redirect_uri: @application.parsed_redirect_uris.first,
                                     response_type: "code", scope: "openid", state: "s"}
    send_password
    app = response.location
    assert_includes app, "/oauth/authorize"

    send_password

    assert_redirected_to app
    assert_equal 1, @user.sessions.count
  end

  test "sending the password again for an app that wants a fresh sign-in is one" do
    send_password
    old = @user.sessions.last

    get "/oauth/authorize", params: {client_id: @application.client_id, redirect_uri: @application.parsed_redirect_uris.first,
                                     response_type: "code", scope: "openid", state: "s", prompt: "login"}
    send_password

    assert_not Session.exists?(old.id)
    assert_equal 1, @user.sessions.count
  end

  test "someone else's password signs them in" do
    send_password
    send_password(users(:bob))

    assert_equal 1, users(:bob).sessions.count
  end

  private

  def send_password(user = @user)
    post signin_path, params: {email_address: user.email_address, password: "password"}
    assert_response :see_other
  end
end
