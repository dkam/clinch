require "test_helper"

class GroupTest < ActiveSupport::TestCase
  # Forward auth joins a user's group names with commas into X-Remote-Groups,
  # so a name with a comma would read downstream as two groups.
  test "rejects a name containing a comma" do
    group = Group.new(name: "viewers,admins")
    assert_not group.valid?
    assert_includes group.errors[:name], "can't contain commas or control characters"
  end

  test "rejects a name containing a newline" do
    group = Group.new(name: "viewers\nadmins")
    assert_not group.valid?
    assert_includes group.errors[:name], "can't contain commas or control characters"
  end

  test "accepts a name with spaces and punctuation other than commas" do
    assert Group.new(name: "Family Members").valid?
    assert Group.new(name: "media.readers-2").valid?
  end
end
