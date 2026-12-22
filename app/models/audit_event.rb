# One thing that happened: a sign-in, a change to an account, or something an
# administrator changed. Written once and never changed, so that the log can be
# trusted, and naming people and things as well as numbering them, so that it
# still reads after they are gone.
#
# An event reads as a sentence: the actor, the action, the subject. Something
# done to one's own account has no subject. Something done by a person who
# hasn't proved who they are, such as failing to sign in, has no actor.
#
# details holds what else is worth knowing. A changed field is [from, to], and
# a changed list {"added" => [...], "removed" => [...]}.
class AuditEvent < ApplicationRecord
  KINDS = {
    "sign-ins" => [
      "signed in", "signed out", "signed out another device", "failed to sign in as"
    ],
    "accounts" => [
      "set up Clinch", "accepted their invitation",
      "asked for a password reset for", "reset their password", "changed their password", "failed to confirm their password",
      "asked to change their email address", "changed their email address", "confirmed their email address",
      "turned on two-factor authentication", "turned off two-factor authentication", "made new backup codes",
      "added passkey", "removed passkey",
      "created API key", "changed API key", "revoked API key"
    ],
    "administration" => [
      "created user", "updated user", "deleted user", "invited again",
      "set application claims for", "removed application claims from",
      "created group", "updated group", "deleted group",
      "created application", "updated application", "deleted application", "regenerated credentials for application",
      "enabled dynamic client registration", "disabled dynamic client registration", "registered application",
      "rotated the signing key", "replaced the signing key"
    ]
  }.freeze

  # The subject of a failed sign-in with an address no account has. What was
  # typed isn't kept: it is sometimes a password, put in the wrong box.
  UNKNOWN_ACCOUNT = "an address no account has".freeze

  RETENTION = 1.year
  # Anyone can make these, as fast as the rate limit allows.
  UNKNOWN_ACCOUNT_RETENTION = 30.days

  # How many the log shows at a time
  PAGE = 50

  validates :action, inclusion: {in: KINDS.values.flatten}

  scope :newest_first, -> { order(id: :desc) }
  scope :of_kind, ->(kind) { where(action: KINDS.fetch(kind)) }
  # What a user did, and what was done to them
  scope :about, ->(user) { where(actor_id: user.id).or(where(subject_type: "User", subject_id: user.id)) }

  # actor is a User, or the name of something that isn't one.
  def self.record(action, subject: nil, actor: nil, label: nil, ip: nil, user_agent: nil, details: {})
    create!(
      action: action,
      actor_id: (actor.id if actor.is_a?(User)),
      actor_email: actor.is_a?(User) ? actor.email_address : actor,
      subject_type: subject&.class&.name,
      subject_id: subject&.id,
      subject_label: label || (label_for(subject) if subject),
      ip_address: ip,
      user_agent: user_agent,
      details: details
    )
  end

  def self.prune
    where(created_at: ...RETENTION.ago)
      .or(where(subject_label: UNKNOWN_ACCOUNT, created_at: ...UNKNOWN_ACCOUNT_RETENTION.ago))
      .delete_all
  end

  def self.label_for(subject)
    subject.try(:email_address) || subject.try(:display_name) || subject.try(:name)
  end

  def readonly?
    persisted?
  end
end
