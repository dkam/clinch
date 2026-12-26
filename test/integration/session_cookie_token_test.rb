require "test_helper"

# Session cookies outlive the database rows they name. Restoring a backup
# rewinds the row numbers, so a cookie naming its session by number would open
# whichever session was given that number next.
class SessionCookieTokenTest < ActionDispatch::IntegrationTest
  HOST = "app.example.com".freeze

  setup do
    app = Application.create!(name: "App", slug: "app", app_type: "forward_auth", domain_pattern: HOST, active: true)
    app.allowed_groups << groups(:everyone)
  end

  test "a cookie from before a restore doesn't open a session made after it" do
    sign_in_to_forward_auth_as(users(:bob), host: HOST)
    old = Session.order(:id).last
    sign_in = {email_address: users(:bob).email_address, password: "password"}
    post signin_path, params: sign_in
    old_ids = [old.id, Session.order(:id).last.id]

    Session.delete_all
    old_ids.uniq.each { |id| users(:alice).sessions.create!(id: id) }

    get profile_path
    assert_redirected_to signin_path

    get "/api/verify", headers: {"X-Forwarded-Host" => HOST, "Accept" => "application/json"}
    assert_response :unauthorized
    assert_nil response.headers["x-remote-user"]
  end
end
