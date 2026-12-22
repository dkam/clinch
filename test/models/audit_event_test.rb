require "test_helper"

class AuditEventTest < ActiveSupport::TestCase
  test "an event can't be changed or removed once written" do
    event = AuditEvent.record("created group", actor: users(:two), label: "Editors")

    assert_raises(ActiveRecord::ReadOnlyRecord) { event.update!(actor_email: "someone-else@example.com") }
    assert_raises(ActiveRecord::ReadOnlyRecord) { event.destroy }
  end

  test "an action it doesn't know is refused" do
    assert_raises(ActiveRecord::RecordInvalid) { AuditEvent.record("did something", actor: users(:two)) }
  end

  test "it outlives the people it is about" do
    user = User.create!(email_address: "leaver@example.com", password: "password123")
    event = AuditEvent.record("deleted user", subject: user, actor: users(:two))
    user.destroy!

    assert_equal "leaver@example.com", event.reload.subject_label
  end

  test "events are kept for a year, and guesses at addresses nobody has for a month" do
    travel(-13.months) { AuditEvent.record("signed out", actor: users(:bob)) }
    kept = travel(-2.months) do
      AuditEvent.record("failed to sign in as", label: AuditEvent::UNKNOWN_ACCOUNT)
      AuditEvent.record("signed out", actor: users(:bob))
    end
    recent = AuditEvent.record("failed to sign in as", label: AuditEvent::UNKNOWN_ACCOUNT)

    OidcTokenCleanupJob.perform_now

    assert_equal [kept, recent], AuditEvent.order(:id).to_a
  end
end
