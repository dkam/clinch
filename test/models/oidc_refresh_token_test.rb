require "test_helper"

class OidcRefreshTokenTest < ActiveSupport::TestCase
  # Family ids are random, so two unrelated chains can draw the same one.
  # Reuse detected on one chain must not revoke the other user's tokens.
  test "revoke_family! leaves another user's tokens with the same family id alone" do
    application = applications(:kavita_app)
    family_id = 42

    reused = OidcRefreshToken.create!(application: application, user: users(:alice), token_family_id: family_id)
    same_chain = OidcRefreshToken.create!(application: application, user: users(:alice), token_family_id: family_id)
    other_user = OidcRefreshToken.create!(application: application, user: users(:bob), token_family_id: family_id)
    other_app = OidcRefreshToken.create!(application: applications(:another_app), user: users(:alice), token_family_id: family_id)

    reused.revoke_family!

    assert same_chain.reload.revoked?
    assert_not other_user.reload.revoked?
    assert_not other_app.reload.revoked?
  end
end
