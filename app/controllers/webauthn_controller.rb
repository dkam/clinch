class WebauthnController < ApplicationController
  before_action :set_webauthn_credential, only: [:destroy]
  skip_before_action :require_authentication, only: [:check]
  require_recent_authentication only: [:new, :challenge, :create]

  # Rate limit check endpoint to prevent enumeration attacks
  rate_limit to: 10, within: 1.minute, only: [:check], with: -> {
    render json: {error: "Too many requests. Try again later."}, status: :too_many_requests
  }

  # GET /webauthn/new
  def new
    @webauthn_credential = WebauthnCredential.new
  end

  # POST /webauthn/challenge
  # Generate registration challenge for creating a new passkey
  def challenge
    user = Current.session&.user
    return render json: {error: "Not authenticated"}, status: :unauthorized unless user

    registration_options = WebAuthn::Credential.options_for_create(
      user: {
        id: user.webauthn_user_handle,
        name: user.email_address,
        display_name: user.name || user.email_address
      },
      exclude: user.webauthn_credentials.pluck(:external_id),
      authenticator_selection: {
        # CLN-02: require user verification when *enrolling* a key, so every new
        # passkey is two factors on its own. "preferred" is satisfied by a touch
        # alone, which proves possession only. Touch-only keys enrolled before
        # this still sign in, but count as one factor; see
        # sessions#webauthn_verify and webauthn_user_verification_test.rb.
        userVerification: "required",
        residentKey: "preferred",
        authenticatorAttachment: "platform" # Prefer platform authenticators first
      }
    )

    # Store challenge in session for verification
    session[:webauthn_challenge] = registration_options.challenge

    render json: registration_options
  end

  # POST /webauthn/create
  # Verify and store the new credential
  def create
    credential_data, nickname = extract_credential_params

    if credential_data.blank? || nickname.blank?
      render json: {error: "Credential and nickname are required"}, status: :unprocessable_entity
      return
    end

    # Retrieve the challenge from session
    challenge = session.delete(:webauthn_challenge)

    if challenge.blank?
      render json: {error: "Invalid or expired session"}, status: :unprocessable_entity
      return
    end

    begin
      # Pass the credential hash directly to WebAuthn gem
      webauthn_credential = WebAuthn::Credential.from_create(credential_data.to_h)

      # Verify the credential against the challenge.
      #
      # user_verification: true is what actually enforces CLN-02 here. The
      # `userVerification: "required"` in the creation options is only a request
      # to the client, and the gem checks the UV flag solely when told to here
      # (AuthenticatorResponse#verify runs verify_item(:user_verified) under
      # `if user_verification`). Without this argument an authenticator that
      # ignores the request enrolls a PIN-less key.
      webauthn_credential.verify(challenge, user_verification: true)

      # Extract credential metadata from the hash
      response = credential_data.to_h
      client_extension_results = response["clientExtensionResults"] || {}

      authenticator_type = if response["response"]["authenticatorAttachment"] == "cross-platform"
        "cross-platform"
      else
        "platform"
      end

      # Determine if this is a backup/synced credential
      backup_eligible = client_extension_results["credProps"]&.dig("rk") || false
      backup_state = client_extension_results["credProps"]&.dig("backup") || false

      # Store the credential
      user = Current.session&.user
      return render json: {error: "Not authenticated"}, status: :unauthorized unless user

      @webauthn_credential = user.webauthn_credentials.create!(
        external_id: Base64.urlsafe_encode64(webauthn_credential.id),
        public_key: Base64.urlsafe_encode64(webauthn_credential.public_key),
        sign_count: webauthn_credential.sign_count,
        nickname: nickname,
        authenticator_type: authenticator_type,
        backup_eligible: backup_eligible,
        backup_state: backup_state,
        user_verified: webauthn_credential.response.authenticator_data.user_verified?
      )

      SecurityMailer.passkey_added(user, nickname: @webauthn_credential.nickname, **security_event_context).deliver_later

      render json: {
        success: true,
        message: "Passkey '#{nickname}' registered successfully",
        credential_id: @webauthn_credential.id
      }
    rescue WebAuthn::Error => e
      Rails.logger.error "WebAuthn registration error: #{e.message}"
      # Log the library message; return a fixed string (see sessions#webauthn_verify).
      render json: {error: "Failed to register passkey."}, status: :unprocessable_entity
    rescue => e
      Rails.logger.error "Unexpected WebAuthn registration error: #{e.class} - #{e.message}"
      render json: {error: "An unexpected error occurred"}, status: :internal_server_error
    end
  end

  # DELETE /webauthn/:id
  # Remove a passkey
  def destroy
    nickname = @webauthn_credential.nickname
    user = @webauthn_credential.user
    @webauthn_credential.destroy

    SecurityMailer.passkey_removed(user, nickname: nickname, **security_event_context).deliver_later

    respond_to do |format|
      format.html {
        redirect_to profile_path,
          notice: "Passkey '#{nickname}' has been removed"
      }
      format.json {
        render json: {
          success: true,
          message: "Passkey '#{nickname}' has been removed"
        }
      }
    end
  end

  # GET /webauthn/check
  # Check if user has WebAuthn credentials (for login page detection)
  # Security: a user without a passkey gets the same response as no user at
  # all. A user with one is necessarily revealed: the login page offers the
  # passkey only after hearing that it exists. Rate limited (10/min/IP).
  def check
    email = params[:email]&.strip&.downcase

    if email.blank?
      render json: {has_webauthn: false, requires_webauthn: false}
      return
    end

    user = User.find_by(email_address: email)

    if user.nil?
      render json: {has_webauthn: false, requires_webauthn: false}
      return
    end

    # Exactly these two keys, as for no user: anything more (TOTP status, say)
    # would tell an existing account from a missing one. requires_webauthn is
    # only said alongside has_webauthn — an admin can require a passkey before
    # the user has one, and the login page ignores it without has_webauthn.
    has_webauthn = user.can_authenticate_with_webauthn?
    render json: {
      has_webauthn: has_webauthn,
      requires_webauthn: has_webauthn && user.require_webauthn?
    }
  end

  private

  def extract_credential_params
    # Use require.permit which is working and reliable
    # The JavaScript sends params both directly and wrapped in webauthn key

    # Try direct parameters first
    credential_params = params.require(:credential).permit(:id, :rawId, :type, response: {}, clientExtensionResults: {})
    nickname = params.require(:nickname)
    [credential_params, nickname]
  rescue ActionController::ParameterMissing
    Rails.logger.error("Using the fallback parameters")
    # Fallback to webauthn-wrapped parameters
    webauthn_params = params.require(:webauthn).permit(:nickname, credential: [:id, :rawId, :type, response: {}, clientExtensionResults: {}])
    [webauthn_params[:credential], webauthn_params[:nickname]]
  end

  def set_webauthn_credential
    user = Current.session&.user
    return render json: {error: "Not authenticated"}, status: :unauthorized unless user
    @webauthn_credential = user.webauthn_credentials.find(params[:id])
  rescue ActiveRecord::RecordNotFound
    respond_to do |format|
      format.html { redirect_to profile_path, alert: "Passkey not found" }
      format.json { render json: {error: "Passkey not found"}, status: :not_found }
    end
  end

  # Helper method to convert Base64 to Base64URL if needed
  def base64_to_base64url(str)
    str.tr("+", "-").tr("/", "_").gsub(/=+$/, "")
  end

  # Helper method to convert Base64URL to Base64 if needed
  def base64url_to_base64(str)
    str.tr("-", "+").tr("_", "/") + "=" * (4 - str.length % 4) % 4
  end
end
