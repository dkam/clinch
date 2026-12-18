class ApiKey < ApplicationRecord
  TOKEN_PREFIX = "clk_".freeze

  belongs_to :user
  belongs_to :application
  has_many :api_key_groups, dependent: :delete_all
  has_many :groups, through: :api_key_groups
  has_many :events, -> { order(:created_at, :id) }, class_name: "ApiKeyEvent", dependent: :delete_all

  # Who is acting on the key, and from where, for its history:
  # {actor: User, ip: String, user_agent: String}. Set by the controller;
  # empty for a key made or changed from the console.
  attr_writer :event_context

  before_validation :generate_token, on: :create
  after_create :record_creation

  validates :name, presence: true
  validates :token_hmac, presence: true, uniqueness: true
  validate :application_must_be_forward_auth, on: [:create, :edit]
  # Only when the key is made or edited: a key whose owner has since lost
  # access or left a group must still save, so that it can be revoked.
  # Use-time checks are in Api::ForwardAuthController.
  validate :groups_must_be_users_own, on: [:create, :edit]
  validate :user_must_have_access, on: [:create, :edit]

  scope :active, -> { where(revoked_at: nil).where("expires_at IS NULL OR expires_at > ?", Time.current) }
  scope :revoked, -> { where.not(revoked_at: nil) }

  attr_accessor :plaintext_token

  def self.find_by_token(plaintext_token)
    return nil if plaintext_token.blank?

    token_hmac = compute_token_hmac(plaintext_token)
    find_by(token_hmac: token_hmac)
  end

  def self.compute_token_hmac(plaintext_token)
    OpenSSL::HMAC.hexdigest("SHA256", TokenHmac::KEY, plaintext_token)
  end

  def expired?
    expires_at.present? && expires_at <= Time.current
  end

  def revoked?
    revoked_at.present?
  end

  def active?
    !expired? && !revoked?
  end

  def revoke!
    transaction do
      update!(revoked_at: Time.current)
      record_event!("revoked")
    end
  end

  # Rename the key or change its groups, and record what changed. The groups
  # given replace the key's own; a key that carried all of its owner's groups
  # carries only these from then on. Returns what changed, as
  # {"name" => [from, to], "groups" => [from, to]} with only the parts that
  # did, or nil if the change isn't allowed (see errors).
  def update_with_history(name:, group_ids:)
    # Start from what is saved. A rejected attempt is rolled back in the
    # database but stays on this object, for the form to show again.
    restore_attributes([:name, :all_groups])
    association(:groups).reset
    association(:api_key_groups).reset

    before = history_snapshot
    changes = nil

    transaction do
      self.name = name
      self.all_groups = false
      # On a saved key this rewrites api_key_groups at once, so an invalid
      # change has to be rolled back rather than merely not saved.
      self.group_ids = group_ids
      raise ActiveRecord::Rollback unless save(context: :edit)

      after = history_snapshot
      changes = before.keys.each_with_object({}) do |key, diff|
        diff[key] = [before[key], after[key]] unless before[key] == after[key]
      end
      record_event!("updated", changes) if changes.any?
    end

    changes
  end

  def touch_last_used!
    update_column(:last_used_at, Time.current)
  end

  # The groups this key carries: the ones chosen when it was made, less any
  # its owner has left since. A key made before keys named their groups
  # carries all of its owner's groups (all_groups), as it always did.
  def effective_groups
    return user.groups.to_a if all_groups?
    groups.to_a & user.groups.to_a
  end

  def record_event!(action, details = {})
    context = @event_context || {}
    events.create!(
      action: action,
      details: details,
      actor_email: context[:actor]&.email_address,
      ip_address: context[:ip],
      user_agent: context[:user_agent]
    )
  end

  private

  # The parts of a key its history tracks, by name.
  def history_snapshot
    {"name" => name, "groups" => history_groups}
  end

  def history_groups
    all_groups? ? "all" : groups.map(&:name).sort
  end

  def record_creation
    record_event!("created", {"name" => name, "application" => application.name, "groups" => history_groups})
  end

  def generate_token
    self.plaintext_token ||= "#{TOKEN_PREFIX}#{SecureRandom.urlsafe_base64(48)}"
    self.token_hmac ||= self.class.compute_token_hmac(plaintext_token)
  end

  def application_must_be_forward_auth
    if application && !application.forward_auth?
      errors.add(:application, "must be a forward auth application")
    end
  end

  def groups_must_be_users_own
    return if all_groups? || user.nil?

    if groups.empty?
      errors.add(:groups, "must include at least one of your groups")
    elsif (groups.to_a - user.groups.to_a).any?
      errors.add(:groups, "must be groups you belong to")
    end
  end

  def user_must_have_access
    return unless user && application
    return if application.user_allowed?(user, groups: effective_groups)

    if !application.user_allowed?(user)
      errors.add(:user, "does not have access to this application")
    elsif groups.any?
      errors.add(:groups, "you chose don't give access to this application")
    end
  end
end
