require "test_helper"

class CustomClaimsTest < ActiveSupport::TestCase
  test "claims written as JSON text are kept as claims" do
    group = Group.create!(name: "claims", custom_claims: '{"team": "backend"}')

    assert_equal({"team" => "backend"}, group.reload.custom_claims)
    group.update!(custom_claims: "")
    assert_equal({}, group.reload.custom_claims)
  end

  test "text that isn't a JSON object is refused, and kept as it was typed" do
    ['{"team": ', "[1, 2]", '"backend"'].each do |text|
      group = Group.new(name: "claims", custom_claims: text)

      assert_not group.valid?, text
      assert_match "must be a JSON object", group.errors[:custom_claims].to_sentence
      assert_equal text, group.custom_claims
    end
  end

  test "reserved names are refused in text too" do
    assert_not Group.new(name: "claims", custom_claims: '{"sub": "someone"}').valid?
  end

  # New users' claims used to be stored as the text that was typed.
  test "a user whose claims were stored as text can be saved, and saving the text again mends them" do
    user = users(:bob)
    user.update_column(:custom_claims, '{"team": "backend"}')
    user = User.find(user.id)

    assert user.update(name: "Bob")
    assert_equal({}, user.parsed_custom_claims)

    user.update!(custom_claims: user.custom_claims)
    assert_equal({"team" => "backend"}, User.find(user.id).parsed_custom_claims)
  end
end
