require "application_system_test_case"

# A browser sends nothing about a checkbox that isn't ticked. These are the
# places where that has to be told apart from not asking.
class UserFormTest < ApplicationSystemTestCase
  setup do
    visit signin_path
    fill_in "Email Address", with: users(:two).email_address
    fill_in "Password", with: "password"
    click_on "Sign in"
    assert_current_path root_path
  end

  test "a new user's form comes back as it was after an error, and is then saved like that" do
    visit new_admin_user_path
    fill_in "Email address", with: users(:bob).email_address
    group_box(:editor_group).check
    uncheck "auto_assign"
    click_on "Create User"

    assert_text "Email address has already been taken"
    assert group_box(:editor_group).checked?
    assert_unchecked_field "auto_assign"

    fill_in "Email address", with: "restricted@example.com"
    click_on "Create User"
    assert_text "User created successfully"
    assert_equal [groups(:editor_group)], User.find_by!(email_address: "restricted@example.com").groups.to_a
  end

  test "a new user can be left out of every group" do
    visit new_admin_user_path
    fill_in "Email address", with: "nowhere@example.com"
    uncheck "auto_assign"
    click_on "Create User"

    assert_text "User created successfully"
    assert_empty User.find_by!(email_address: "nowhere@example.com").groups
  end

  test "a user can be taken out of their last group" do
    bob = users(:bob)
    visit edit_admin_user_path(bob)
    bob.groups.each { |group| find("input[name='user[group_ids][]'][value='#{group.id}']").uncheck }
    click_on "Update User"

    assert_text "User updated successfully"
    assert_empty bob.reload.groups
  end

  private

  def group_box(name)
    find("input[name='user[group_ids][]'][value='#{groups(name).id}']")
  end
end
