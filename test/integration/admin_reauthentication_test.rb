require "test_helper"

# Changing anything in the admin area takes a password entered in the last 15
# minutes, so a copied session cookie can look but not touch.
class AdminReauthenticationTest < ActionDispatch::IntegrationTest
  TURBO = {"Accept" => "text/vnd.turbo-stream.html, text/html, application/xhtml+xml"}.freeze

  setup do
    @admin = users(:two)
    sign_in_as(@admin) # the session cookie and nothing else, as a thief would have
  end

  # Goes by the routes, so that an action added later is covered too.
  test "every admin request that isn't a read asks for the password" do
    changes = admin_routes.reject { |route| route.verb == "GET" }
    assert_operator changes.size, :>=, 14

    changes.each do |route|
      path = route.path.spec.to_s.delete_suffix("(.:format)").sub(":id", "0")
      process route.verb.split("|").first.downcase, path

      assert_redirected_to new_reauthentication_path, "#{route.verb} #{path} went ahead without the password"
    end
  end

  test "a refused change changes nothing, and says so once the password is confirmed" do
    group = groups(:one)

    delete admin_group_path(group), headers: {"Referer" => admin_group_url(group)}
    assert_redirected_to new_reauthentication_path
    assert Group.exists?(group.id)

    confirm_password
    assert_redirected_to admin_group_path(group)
    follow_redirect!
    assert_match "wasn&#39;t made", response.body

    delete admin_group_path(group)
    assert_redirected_to admin_groups_path
    assert_not Group.exists?(group.id)
  end

  # Asked before the form is filled in, not after, when it would be lost.
  test "a form asks before it is shown, then opens" do
    [new_admin_user_path, edit_admin_group_path(groups(:one)), new_admin_application_path].each do |form|
      get form
      assert_redirected_to new_reauthentication_path

      confirm_password
      assert_redirected_to form
      follow_redirect!
      assert_response :success
      assert_no_match "wasn&#39;t made", response.body

      sign_in_as(@admin)
    end
  end

  # Turbo sends a form with this Accept header, and it stays on its page to be
  # sent again. test/system/reauthentication_test.rb has the browser's half.
  test "a form sent by Turbo asks over its page, and goes through once the password is confirmed" do
    group = groups(:one)

    delete admin_group_path(group), headers: TURBO
    assert_response :forbidden
    assert_select "turbo-stream[action=update][target=reauthentication]"
    assert Group.exists?(group.id)

    post reauthentication_path, params: {password: "wrong", in_page: true}, headers: TURBO
    assert_response :unprocessable_entity
    assert_select "turbo-stream[target=reauthentication_error]", text: /Incorrect password/

    delete admin_group_path(group), headers: TURBO
    assert_response :forbidden

    post reauthentication_path, params: {password: "password", in_page: true}, headers: TURBO
    assert_response :no_content

    delete admin_group_path(group), headers: TURBO
    assert_redirected_to admin_groups_path
    assert_not Group.exists?(group.id)
  end

  test "looking around doesn't ask" do
    [admin_root_path, admin_users_path, admin_user_path(users(:bob)), admin_groups_path, admin_applications_path, admin_access_path].each do |page|
      get page
      assert_response :success, page
    end
  end

  test "the password holds for fifteen minutes" do
    confirm_password
    travel 16.minutes do
      delete admin_group_path(groups(:one))
      assert_redirected_to new_reauthentication_path
    end
  end

  test "someone who isn't an administrator is turned away, not asked" do
    sign_in_as(users(:bob))
    delete admin_group_path(groups(:one))
    assert_redirected_to root_path
  end

  private

  def admin_routes
    Rails.application.routes.routes.select { |route| route.defaults[:controller].to_s.start_with?("admin/") }
  end
end
