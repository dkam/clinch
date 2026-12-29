require "application_system_test_case"

# Being asked for the password on saving a form, in a real browser: the form
# has to still be there afterwards, as it was filled in, and to be sent by
# itself. What the server does is in AdminReauthenticationTest.
class ReauthenticationTest < ApplicationSystemTestCase
  setup do
    @forgery_was = ActionController::Base.allow_forgery_protection
    ActionController::Base.allow_forgery_protection = true

    @group = groups(:one)
    visit signin_path
    fill_in "Email Address", with: users(:two).email_address
    fill_in "Password", with: "password"
    click_on "Sign in"
    assert_current_path root_path
  end

  teardown do
    ActionController::Base.allow_forgery_protection = @forgery_was
  end

  test "a new application is saved as it was filled in, icon included" do
    visit new_admin_application_path
    fill_in_application

    travel 16.minutes do
      click_on "Create Application"
      confirm_with "password"
      assert_text "Application created successfully."
    end

    app = Application.find_by!(slug: "slow-app")
    assert_equal "Took a while to fill in", app.description
    assert_equal ["https://slow.example.com/callback"], app.parsed_redirect_uris
    assert_equal [@group], app.allowed_groups.to_a
    assert app.icon.attached?
  end

  test "a wrong password can be tried again, and cancelling leaves the form alone" do
    visit new_admin_application_path
    fill_in_application

    travel 16.minutes do
      click_on "Create Application"
      confirm_with "wrong"
      within("dialog") do
        assert_text "Incorrect password."
        assert_field "Password", with: ""
        click_on "Cancel"
      end

      assert_no_selector "dialog"
      assert_field "Name", with: "Slow App"
      assert_not Application.exists?(slug: "slow-app")

      click_on "Create Application"
      confirm_with "password"
      assert_text "Application created successfully."
    end
  end

  test "deleting something asks whether you're sure once, not again after the password" do
    visit admin_group_path(@group)

    travel 16.minutes do
      accept_confirm { click_on "Delete" }
      confirm_with "password"
      assert_current_path admin_groups_path
    end

    assert_not Group.exists?(@group.id)
  end

  # Turbo makes a form for these, and throws it away once it's been sent.
  test "a link that makes a change goes through too" do
    user = User.create!(email_address: "leaving@example.com", password: "password123")
    visit admin_users_path

    travel 16.minutes do
      accept_confirm { find("a[data-turbo-method=delete][href='#{admin_user_path(user)}']").click }
      confirm_with "password"
      assert_text "deleted"
    end

    assert_not User.exists?(user.id)
  end

  private

  def fill_in_application
    fill_in "Name", with: "Slow App"
    fill_in "Slug", with: "slow-app"
    fill_in "Description", with: "Took a while to fill in"
    fill_in "Redirect URIs", with: "https://slow.example.com/callback"
    find("input[name='application[group_ids][]'][value='#{@group.id}']").check
    attach_file "application[icon]", Rails.public_path.join("icon.png"), make_visible: true
  end

  def confirm_with(password)
    within("dialog") do
      fill_in "Password", with: password
      click_on "Continue"
    end
  end
end
