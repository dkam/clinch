class OidcJwtService
  extend ClaimsMerger

  class << self
    # Generate an ID token (JWT) for the user
    def generate_id_token(user, application, consent: nil, nonce: nil, access_token: nil, auth_time: nil, acr: nil, scopes: "openid", claims_requests: {})
      now = Time.current.to_i
      # Use application's configured ID token TTL (defaults to 1 hour)
      ttl = application.id_token_expiry_seconds

      subject = OidcPairwiseSubject.for(user, application)

      # Parse scopes (space-separated string)
      requested_scopes = scopes.to_s.split

      # Parse claims_requests parameter for id_token context
      id_token_claims = claims_requests["id_token"] || {}

      # Required claims (always included per OIDC Core spec)
      payload = {
        iss: issuer_url,
        sub: subject,
        aud: application.client_id,
        exp: now + ttl,
        iat: now
      }

      # Email claims (only if 'email' scope requested AND either no claims filter OR email requested)
      if requested_scopes.include?("email")
        if should_include_claim?("email", id_token_claims)
          payload[:email] = user.email_address
        end
        if should_include_claim?("email_verified", id_token_claims)
          payload[:email_verified] = user.email_verified?
        end
      end

      # Profile claims (only if 'profile' scope requested)
      if requested_scopes.include?("profile")
        if should_include_claim?("preferred_username", id_token_claims) && user.claim_preferred_username
          payload[:preferred_username] = user.claim_preferred_username
        end
        if should_include_claim?("name", id_token_claims) && user.claim_name
          payload[:name] = user.claim_name
        end
        if should_include_claim?("updated_at", id_token_claims)
          payload[:updated_at] = user.updated_at.to_i
        end
      end

      # Add nonce if provided (OIDC requires this for implicit flow)
      payload[:nonce] = nonce if nonce.present?

      # Add auth_time if provided (OIDC Core §2 - required when max_age is used)
      payload[:auth_time] = auth_time if auth_time.present?

      # Add acr if provided (OIDC Core §2 - authentication context class reference)
      payload[:acr] = acr if acr.present?

      # Back-Channel Logout 1.0 §2.1: discovery advertises
      # backchannel_logout_session_supported, so ID tokens carry the sid that
      # logout tokens will name.
      payload[:sid] = consent.sid if consent

      # Add azp (authorized party) - the client_id this token was issued to
      # OIDC Core §2 - required when aud has multiple values, optional but useful for single
      payload[:azp] = application.client_id

      # Add at_hash if access token is provided (OIDC Core spec §3.1.3.6)
      # at_hash = left-most 128 bits of SHA-256 hash of access token, base64url encoded
      if access_token.present?
        sha256 = Digest::SHA256.digest(access_token)
        at_hash = Base64.urlsafe_encode64(sha256[0..15], padding: false)
        payload[:at_hash] = at_hash
      end

      # Groups claims (only if 'groups' scope requested AND requested in claims parameter)
      if requested_scopes.include?("groups") && user.groups.any?
        if should_include_claim?("groups", id_token_claims)
          payload[:groups] = user.groups.pluck(:name)
        end
      end

      # Merge custom claims from groups (arrays are combined, not overwritten)
      # Note: Custom claims from groups are always merged (not scope-dependent)
      # Reserved claims are stripped as defense-in-depth (also validated at model layer)
      user.groups.each do |group|
        payload = deep_merge_claims(payload, OidcClaims.without_reserved(group.parsed_custom_claims))
      end

      # Merge custom claims from user (arrays are combined, other values override)
      payload = deep_merge_claims(payload, OidcClaims.without_reserved(user.parsed_custom_claims))

      # Merge app-specific custom claims (highest priority, arrays are combined)
      payload = deep_merge_claims(payload, OidcClaims.without_reserved(application.custom_claims_for_user(user)))

      # Filter custom claims based on claims parameter
      # If claims parameter is present, only include requested custom claims
      if id_token_claims.any?
        payload = OidcClaims.filter_custom(payload, id_token_claims)
      end

      JWT.encode(payload, private_key, "RS256", {kid: key_id, typ: "JWT"})
    end

    # Generate a backchannel logout token (JWT)
    # Per OIDC Back-Channel Logout 1.0 §2.4, this token:
    # - MUST include iss, aud, iat, exp, jti, events claims
    # - MUST include sub or sid (or both) - we always include both
    # - MUST NOT include nonce claim
    # - SHOULD be explicitly typed as logout+jwt, so it can't pass for an ID token
    # Takes plain values: it is minted in a job, when the consent may be gone.
    def generate_logout_token(client_id:, subject:, sid:)
      now = Time.current.to_i

      payload = {
        iss: issuer_url,
        sub: subject,  # Pairwise subject identifier
        aud: client_id,
        iat: now,
        exp: now + 2.minutes.to_i,  # Delivered at once, so it needn't live long
        jti: SecureRandom.uuid,  # Unique identifier for this logout token
        sid: sid,  # The sid the RP saw in its ID tokens
        events: {
          "http://schemas.openid.net/event/backchannel-logout" => {}
        }
      }

      JWT.encode(payload, private_key, "RS256", {kid: key_id, typ: "logout+jwt"})
    end

    # Decode and verify an ID token
    def decode_id_token(token)
      verify(token)
    end

    # The claims of an ID token this provider signed, given as id_token_hint at
    # logout, or nil. Expiry is not checked: RP-Initiated Logout 1.0 §2 asks the
    # OP to accept a hint whose exp has passed, since RPs often log a user out
    # long after their ID token expired.
    def decode_id_token_hint(token)
      return nil if token.blank?

      verify(token, verify_expiration: false, iss: issuer_url, verify_iss: true).first
    rescue JWT::DecodeError
      nil
    end

    # RFC 9068 — JWT Profile for OAuth 2.0 Access Tokens.
    #
    # Issued instead of an opaque handle when the client sets
    # access_token_format: "jwt" (ADR 0007). The resource server verifies this
    # offline against /.well-known/jwks.json — no introspection call, so its
    # request path does not depend on clinch being reachable.
    #
    # The token still has a row in oidc_access_tokens: `jti` is that row's
    # token_hmac, so a JWT presented back to /oauth/introspect or /oauth/revoke
    # resolves to the same record an opaque token would. The HMAC is a one-way
    # digest of a random string, so naming it here discloses nothing the holder
    # doesn't already have.
    #
    # Identity claims are gated on scope exactly as introspection and userinfo
    # gate them (ADR 0005) — with the sharper edge that a JWT is readable by
    # anyone holding it, so an over-broad scope leaks further here.
    def generate_access_token(access_token, consent: nil)
      user = access_token.user
      application = access_token.application
      scopes = access_token.scope.to_s.split

      payload = {
        iss: issuer_url,
        sub: OidcPairwiseSubject.for(user, application),
        # RFC 8707: the resource the token was bound to. Falls back to the
        # client_id when no resource indicator was used, mirroring introspection.
        aud: access_token.resource.presence || application.client_id,
        exp: access_token.expires_at.to_i,
        iat: access_token.created_at.to_i,
        jti: access_token.token_hmac,
        client_id: application.client_id,
        scope: access_token.scope.to_s
      }

      payload[:email] = user.email_address if scopes.include?("email")
      payload[:groups] = user.groups.pluck(:name) if scopes.include?("groups")

      # RFC 9068 §2.1: the typ header MUST be at+jwt, so a resource server can
      # refuse an ID token presented as an access token (and vice versa).
      JWT.encode(payload, private_key, "RS256", {kid: key_id, typ: "at+jwt"})
    end

    # Verify a presented RFC 9068 access token and return its payload, or nil if
    # it is not one of ours: bad signature, wrong typ, expired, or simply not a
    # JWT. Never raises — every failure is an anonymous nil, because callers
    # turn it into the same opaque 401.
    def decode_access_token(token)
      payload, header = verify(token, verify_expiration: true)
      return nil unless header["typ"] == "at+jwt"
      return nil unless payload["iss"] == issuer_url

      payload
    rescue JWT::DecodeError
      nil
    end

    # The public keys in JWK format for the JWKS endpoint, the one in use first
    def jwks
      {
        keys: public_keys.map { |kid, key|
          {
            kty: "RSA",
            kid: kid,
            use: "sig",
            alg: "RS256",
            n: Base64.urlsafe_encode64(key.n.to_s(2), padding: false),
            e: Base64.urlsafe_encode64(key.e.to_s(2), padding: false)
          }
        }
      }
    end

    # Get the issuer URL (base URL of this OIDC provider)
    def issuer_url
      # In production, this should come from ENV or config
      # For now, we'll use a placeholder that can be overridden
      host = ENV.fetch("CLINCH_HOST", "localhost:3000")
      # Ensure URL has protocol - use https:// in production, http:// in development
      if host.match?(/^https?:\/\//)
        host
      else
        protocol = Rails.env.production? ? "https" : "http"
        "#{protocol}://#{host}"
      end
    end

    # The public half of the key in use — public by definition; it is published
    # at /.well-known/jwks.json.
    def public_key
      private_key.public_key
    end

    # Whether the key comes from the environment or credentials, so that Clinch
    # can't rotate it.
    def key_configured?
      configured_key(:oidc_private_key).present?
    end

    private

    # The key to sign with. Looked up each time, so that a rotation reaches
    # every process without a restart.
    def private_key
      load_key(configured_key(:oidc_private_key) || OidcSigningKey.current.private_key_pem)
    end

    # Every key a token may have been signed with, by key id: the one in use,
    # and those published alongside it while keys are rotated.
    def public_keys
      others = if key_configured?
        [configured_key(:oidc_previous_private_key)].compact
      else
        OidcSigningKey.published.map(&:private_key_pem)
      end

      [private_key, *others.map { |source| load_key(source) }].to_h { |key| [key_id(key), key.public_key] }
    end

    def verify(token, **options)
      JWT.decode(token, nil, true, {algorithm: "RS256", **options}) { |header| public_keys[header["kid"]] }
    end

    # From the environment (best for Docker), or else Rails credentials
    def configured_key(name)
      ENV[name.to_s.upcase].presence || Rails.application.credentials[name].presence
    end

    # Reading a key takes longer than signing with it, so each is read once.
    def load_key(source)
      @loaded_keys ||= {}
      @loaded_keys[source] ||= begin
        # Handle both actual newlines and escaped \n sequences
        # Some .env loaders may escape newlines, so we need to convert them back
        key_data = source.gsub("\\n", "\n")
        OpenSSL::PKey::RSA.new(key_data)
      rescue OpenSSL::PKey::RSAError => e
        Rails.logger.error "OIDC: Failed to load private key: #{e.message}"
        # Never log key content, only its shape
        Rails.logger.error "OIDC: Key source length: #{source.length}, PEM header: #{key_data.include?("-----BEGIN")}, lines: #{key_data.count("\n") + 1}"
        raise "Invalid OIDC private key format. Please ensure the key is in PEM format with proper newlines."
      end
    end

    # Key identifier (fingerprint of the public key)
    def key_id(key = private_key)
      Digest::SHA256.hexdigest(key.public_key.to_pem)[0..15]
    end

    # Check if a claim should be included based on claims parameter
    # Returns true if:
    # - No claims parameter specified (include all scope-based claims)
    # - Claim is explicitly requested (even with null spec or essential: true)
    def should_include_claim?(claim_name, id_token_claims)
      # No claims parameter = include all scope-based claims
      return true if id_token_claims.empty?

      # Check if claim is requested
      return false unless id_token_claims.key?(claim_name)

      # Claim specification can be:
      # - null (requested)
      # - true (essential, requested)
      # - false (not requested)
      # - Hash with essential/value/values

      claim_spec = id_token_claims[claim_name]
      return true if claim_spec.nil? || claim_spec == true
      return false if claim_spec == false

      # If it's a hash, the claim is requested (filtering happens later)
      true if claim_spec.is_a?(Hash)
    end
  end
end
