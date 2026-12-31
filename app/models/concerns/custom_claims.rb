# Extra OIDC claims an administrator writes as JSON: for a group, for a user,
# or for a user in one application.
module CustomClaims
  extend ActiveSupport::Concern

  included do
    # Only what is being changed, so that a record saved before this was
    # checked can still be saved for some other reason.
    validate :custom_claims_are_an_object, if: :custom_claims_changed?
    validate :no_reserved_claim_names
  end

  # A form sends them as text. Text that isn't a JSON object is kept as it was
  # typed, for the form to show again with the error.
  def custom_claims=(claims)
    super(claims.is_a?(String) ? parse_claims(claims) : claims || {})
  end

  def parsed_custom_claims
    custom_claims.is_a?(Hash) ? custom_claims : {}
  end

  private

  def parse_claims(text)
    return {} if text.blank?

    claims = JSON.parse(text)
    claims.is_a?(Hash) ? claims : text
  rescue JSON::ParserError
    text
  end

  def custom_claims_are_an_object
    return if custom_claims.is_a?(Hash)

    errors.add(:custom_claims, 'must be a JSON object, like {"team": "backend"}')
  end

  def no_reserved_claim_names
    reserved_used = parsed_custom_claims.keys.map(&:to_s) & OidcClaims::RESERVED
    if reserved_used.any?
      errors.add(:custom_claims, "cannot override reserved OIDC claims: #{reserved_used.join(", ")}")
    end
  end
end
