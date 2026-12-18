class OidcRefreshToken < ApplicationRecord
  belongs_to :application
  belongs_to :user
  belongs_to :oidc_access_token, optional: true # nulled once the cleanup job deletes it
  belongs_to :oidc_authorization_code, optional: true
  belongs_to :oidc_device_code, optional: true

  before_validation :generate_token, on: :create
  before_validation :set_expiry, on: :create
  before_validation :set_token_family_id, on: :create

  validates :token_hmac, presence: true, uniqueness: true

  scope :valid, -> { where("expires_at > ?", Time.current).where(revoked_at: nil) }
  scope :expired, -> { where("expires_at <= ?", Time.current) }
  scope :revoked, -> { where.not(revoked_at: nil) }
  scope :active, -> { valid }

  # For token rotation detection (prevents reuse attacks)
  scope :in_family, ->(family_id) { where(token_family_id: family_id) }

  attr_accessor :token  # Store plaintext token temporarily for returning to client

  # Find refresh token by plaintext token using HMAC verification
  def self.find_by_token(plaintext_token)
    return nil if plaintext_token.blank?

    token_hmac = compute_token_hmac(plaintext_token)
    find_by(token_hmac: token_hmac)
  end

  # Compute HMAC for token lookup
  def self.compute_token_hmac(plaintext_token)
    OpenSSL::HMAC.hexdigest("SHA256", TokenHmac::KEY, plaintext_token)
  end

  def expired?
    expires_at <= Time.current
  end

  def revoked?
    revoked_at.present?
  end

  def active?
    !expired? && !revoked?
  end

  def revoke!
    update!(revoked_at: Time.current)
  end

  # Revoke all refresh tokens in the same family (token rotation security).
  # Also revoke every access token issued within the family: on a detected reuse
  # attack the stolen chain's access tokens must not remain usable at /userinfo
  # until they expire.
  #
  # Rotation never changes a token's user or application, so the family is
  # looked up within them too: should two chains ever draw the same random
  # family id, reuse of one must not revoke the other user's tokens.
  def revoke_family!
    return unless token_family_id.present?

    now = Time.current
    family = OidcRefreshToken.in_family(token_family_id).where(user_id: user_id, application_id: application_id)
    access_token_ids = family.pluck(:oidc_access_token_id).compact.uniq

    family.update_all(revoked_at: now)
    if access_token_ids.any?
      OidcAccessToken.where(id: access_token_ids, revoked_at: nil).update_all(revoked_at: now)
    end
  end

  private

  def generate_token
    # Generate random plaintext token
    self.token ||= SecureRandom.urlsafe_base64(48)
    # Store HMAC in database (not plaintext)
    self.token_hmac ||= self.class.compute_token_hmac(token)
  end

  def set_expiry
    # Use application's configured refresh token TTL
    self.expires_at ||= application.refresh_token_expiry
  end

  def set_token_family_id
    # Use a random ID to group tokens in the same rotation chain
    # This helps detect token reuse attacks. 62 bits, not 31: at 31 bits two
    # chains share an id by the time ~50k have been issued. SQLite integer
    # columns hold 64 bits, so no schema change was needed.
    self.token_family_id ||= SecureRandom.random_number(2**62)
  end
end
