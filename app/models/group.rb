class Group < ApplicationRecord
  has_many :user_groups, dependent: :destroy
  has_many :users, through: :user_groups
  has_many :application_groups, dependent: :destroy
  # dependent: :destroy on a :through association destroys the join rows, not
  # the applications. Without it, `group.applications = [...]` deletes removed
  # links with delete_all, skipping ApplicationGroup's after_commit, so the
  # forward-auth cache kept granting access the admin had just taken away.
  has_many :applications, through: :application_groups, dependent: :destroy
  has_many :api_key_groups, dependent: :delete_all

  validates :name, presence: true, uniqueness: {case_sensitive: false}
  # Forward auth sends a user's groups as one comma-separated header, so a
  # comma in a name would read downstream as two groups, and a control
  # character (a newline) can't go in a header at all.
  validates :name, format: {without: /[,[:cntrl:]]/, message: "can't contain commas or control characters"}
  normalizes :name, with: ->(name) { name.strip.downcase }
  validate :no_reserved_claim_names

  scope :auto_assign, -> { where(auto_assign: true) }
  scope :admin, -> { where(admin: true) }

  before_destroy :ensure_other_admin_group_exists

  # Parse custom_claims JSON field
  def parsed_custom_claims
    return {} if custom_claims.blank?
    custom_claims.is_a?(Hash) ? custom_claims : {}
  end

  private

  def ensure_other_admin_group_exists
    return unless admin?
    return if Group.where(admin: true).where.not(id: id).exists?
    errors.add(:base, "cannot delete the last administrators group")
    throw :abort
  end

  def no_reserved_claim_names
    return if custom_claims.blank?

    reserved_used = parsed_custom_claims.keys.map(&:to_s) & OidcClaims::RESERVED
    if reserved_used.any?
      errors.add(:custom_claims, "cannot override reserved OIDC claims: #{reserved_used.join(", ")}")
    end
  end
end
