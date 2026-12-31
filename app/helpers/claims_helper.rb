module ClaimsHelper
  include ClaimsMerger

  # Custom claims for a form to show: laid out for reading, or as they were
  # typed if that wasn't JSON.
  def claims_text(claims)
    return "" if claims.blank?

    claims.is_a?(String) ? claims : JSON.pretty_generate(claims)
  end

  # Preview final merged claims for a user accessing an application
  def preview_user_claims(user, application)
    claims = {
      # Standard OIDC claims
      email: user.email_address,
      email_verified: user.email_verified?,
      preferred_username: user.claim_preferred_username,
      name: user.claim_name
    }.compact

    # Add groups
    if user.groups.any?
      claims[:groups] = user.groups.pluck(:name)
    end

    # Merge group custom claims (arrays are combined, not overwritten)
    user.groups.each do |group|
      claims = deep_merge_claims(claims, group.parsed_custom_claims)
    end

    # Merge user custom claims (arrays are combined, other values override)
    claims = deep_merge_claims(claims, user.parsed_custom_claims)

    # Merge app-specific claims (arrays are combined)
    deep_merge_claims(claims, application.custom_claims_for_user(user))
  end

  # Get claim sources breakdown for display
  def claim_sources(user, application)
    sources = []

    # Group claims
    user.groups.each do |group|
      if group.parsed_custom_claims.any?
        sources << {
          type: :group,
          name: group.name,
          claims: group.parsed_custom_claims
        }
      end
    end

    # User claims
    if user.parsed_custom_claims.any?
      sources << {
        type: :user,
        name: "User Override",
        claims: user.parsed_custom_claims
      }
    end

    # App-specific claims
    app_claims = application.custom_claims_for_user(user)
    if app_claims.any?
      sources << {
        type: :application,
        name: "App-Specific (#{application.name})",
        claims: app_claims
      }
    end

    sources
  end
end
