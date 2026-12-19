class SessionsController < ApplicationController
  allow_unauthenticated_access only: %i[new create verify_totp webauthn_challenge webauthn_verify]
  rate_limit to: 20, within: 3.minutes, only: :create, with: -> { redirect_to signin_path, alert: "Too many attempts. Try again later." }
  # POST only: loading the code form is not an attempt (CLN-03).
  rate_limit to: 10, within: 3.minutes, only: :verify_totp, if: -> { request.post? }, with: -> { redirect_to totp_verification_path, alert: "Too many attempts. Try again later." }
  rate_limit to: 10, within: 3.minutes, only: [:webauthn_challenge, :webauthn_verify], with: -> { render json: {error: "Too many attempts. Try again later."}, status: :too_many_requests }

  # How long a half-finished sign-in (password accepted, second factor pending;
  # or a passkey challenge issued) stays open. Without it the second-factor
  # step could be held open indefinitely (CLN-03).
  PENDING_SIGN_IN_TTL = 5.minutes

  THROTTLED_MESSAGE = "Too many failed attempts for this account. Try again later.".freeze

  def new
    # Redirect to signup if this is first run
    if User.count.zero?
      respond_to do |format|
        format.html { redirect_to signup_path }
        format.json { render json: {error: "No users exist. Please complete initial setup."}, status: :service_unavailable }
      end
      return
    end

    # /api/verify sends a browser here when it has no cookie for the app. One
    # that is signed in on this host goes straight back with a one-time token,
    # which /api/verify exchanges for the app's own cookie (ADR 0009). Writing
    # the session cookie again clears what earlier versions left on the
    # parent domain.
    if authenticated? && (return_to = validate_redirect_url(params[:rd]))
      write_session_cookies(Current.session)
      redirect_to with_forward_auth_token(return_to, Current.session, params[:fa_state]), allow_other_host: true
      return
    end

    # One that isn't signed in keeps the state for the token it will be sent
    # back with once it is, whichever way it signs in.
    remember_forward_auth_state(params[:fa_state]) if params[:rd].present?

    # Extract login_hint from the return URL for pre-filling the email field (OIDC spec)
    @login_hint = nil
    if session[:return_to_after_authenticating].present?
      begin
        uri = URI.parse(session[:return_to_after_authenticating])
        if uri.query.present?
          query_params = Rack::Utils.parse_query(uri.query)
          @login_hint = query_params["login_hint"]
        end
      rescue URI::InvalidURIError
        # Ignore parsing errors
      end
    end

    allow_oauth_redirect_in_csp

    respond_to do |format|
      format.html # render HTML login page
      format.json { render json: {error: "Authentication required"}, status: :unauthorized }
    end
  end

  def create
    email = params[:email_address].to_s
    if SignInThrottle.blocked?(:password, email)
      redirect_to signin_path, alert: THROTTLED_MESSAGE
      return
    end

    user = User.authenticate_by(params.permit(:email_address, :password))

    if user.nil?
      SignInThrottle.record_failure(:password, email)
      redirect_to signin_path, alert: "Invalid email address or password."
      return
    end

    SignInThrottle.clear(:password, email)

    # Store the redirect URL from forward auth if present (after validation)
    if params[:rd].present?
      validated_url = validate_redirect_url(params[:rd])
      session[:return_to_after_authenticating] = validated_url if validated_url
    end

    # Check if user is active
    unless user.active?
      if user.pending_invitation?
        redirect_to signin_path, alert: "Please check your email for an invitation to set up your account."
      else
        redirect_to signin_path, alert: "Your account is not active. Please contact an administrator."
      end
      return
    end

    # Check if TOTP is required or enabled
    if user.totp_required? || user.totp_enabled?
      # If TOTP is required but not yet set up, redirect to setup
      if user.totp_required? && !user.totp_enabled?
        begin_required_totp_setup(user)
        # Preserve the redirect URL through TOTP setup
        if params[:rd].present?
          validated_url = validate_redirect_url(params[:rd])
          session[:totp_redirect_url] = validated_url if validated_url
        end
        redirect_to new_totp_path, alert: "Your administrator requires two-factor authentication. Please set it up now to continue."
        return
      end

      # TOTP is enabled, proceed to verification
      # Store user ID in session temporarily for TOTP verification
      session[:pending_totp_user_id] = user.id
      session[:pending_totp_started_at] = Time.current.to_i
      session[:pending_remember_me] = remember_me?
      # Preserve the redirect URL through TOTP verification (after validation)
      if params[:rd].present?
        validated_url = validate_redirect_url(params[:rd])
        session[:totp_redirect_url] = validated_url if validated_url
      end
      redirect_to totp_verification_path(rd: params[:rd])
      return
    end

    # Sign in successful (password only)
    start_new_session_for user, acr: "1", remember_me: remember_me?

    # Use status: :see_other to ensure browser makes a GET request
    # This prevents Turbo from converting it to a TURBO_STREAM request
    redirect_to after_authentication_url, notice: "Signed in successfully.", allow_other_host: true, status: :see_other
  end

  def verify_totp
    # The form can arrive again after it has signed the browser in: a second
    # click or Enter while the browser is still on its way to the app, or a
    # password manager submitting it as well as the user. The pending sign-in
    # is gone by then, so this has to come first, or a signed-in user is told
    # their session expired. Send the repeat where the first one went.
    if authenticated?
      destination = session[:totp_signed_in_to] if pending_fresh?(:totp_signed_in_at)
      redirect_to destination || root_path, allow_other_host: true
      return
    end

    # Get the pending user from session
    user_id = session[:pending_totp_user_id]
    unless user_id && pending_fresh?(:pending_totp_started_at)
      session.delete(:pending_totp_user_id)
      session.delete(:pending_totp_started_at)
      redirect_to signin_path, alert: "Session expired. Please sign in again."
      return
    end

    user = User.find_by(id: user_id)
    unless user
      session.delete(:pending_totp_user_id)
      redirect_to signin_path, alert: "Session expired. Please sign in again."
      return
    end

    # Handle form submission
    if request.post?
      code = params[:code]&.strip

      # Re-check account status: active? was verified at the password step, but an
      # admin may have disabled the account while the user sat on this 2FA screen.
      # Without this, a disabled account could still mint a valid session here.
      unless user.active?
        session.delete(:pending_totp_user_id)
        session.delete(:pending_remember_me)
        redirect_to signin_path, alert: "Your account is not active. Please contact an administrator."
        return
      end

      if SignInThrottle.blocked?(:totp, user.id)
        redirect_to totp_verification_path, alert: THROTTLED_MESSAGE
        return
      end

      remember_me = session.delete(:pending_remember_me) || false

      # Try TOTP verification first (password + TOTP = 2FA)
      if user.verify_totp(code)
        SignInThrottle.clear(:totp, user.id)
        session.delete(:pending_totp_user_id)
        session.delete(:pending_totp_started_at)
        # Restore redirect URL if it was preserved
        if session[:totp_redirect_url].present?
          session[:return_to_after_authenticating] = session.delete(:totp_redirect_url)
        end
        start_new_session_for user, acr: "2", remember_me: remember_me
        redirect_to totp_destination, notice: "Signed in successfully.", allow_other_host: true
        return
      end

      # Try backup code verification (password + backup code = 2FA)
      if user.verify_backup_code(code)
        SignInThrottle.clear(:totp, user.id)
        session.delete(:pending_totp_user_id)
        session.delete(:pending_totp_started_at)
        # Restore redirect URL if it was preserved
        if session[:totp_redirect_url].present?
          session[:return_to_after_authenticating] = session.delete(:totp_redirect_url)
        end
        start_new_session_for user, acr: "2", remember_me: remember_me
        redirect_to totp_destination, notice: "Signed in successfully using backup code.", allow_other_host: true
        return
      end

      # Invalid code
      SignInThrottle.record_failure(:totp, user.id)
      redirect_to totp_verification_path, alert: "Invalid verification code. Please try again."
      nil
    end

    # Pass data to the view for passkey option
    @user_has_webauthn = user&.can_authenticate_with_webauthn?
    @pending_email = user&.email_address

    allow_oauth_redirect_in_csp

    # Just render the form
  end

  def destroy
    # Send backchannel logout notifications before terminating session
    if authenticated?
      user = Current.session.user
      send_backchannel_logout_notifications(user)
    end

    terminate_session
    redirect_to signin_path, status: :see_other, notice: "Signed out successfully."
  end

  def destroy_other
    session = Current.session.user.sessions.find(params[:id])
    session.destroy
    redirect_to active_sessions_path, notice: "Session revoked successfully."
  end

  # WebAuthn authentication methods
  def webauthn_challenge
    email = params[:email]&.strip&.downcase

    if email.blank?
      render json: {error: "Email is required"}, status: :unprocessable_entity
      return
    end

    user = User.find_by(email_address: email)

    if user.nil? || !user.can_authenticate_with_webauthn?
      render json: {error: "User not found or WebAuthn not available"}, status: :unprocessable_entity
      return
    end

    # Store user ID in session for verification
    session[:pending_webauthn_user_id] = user.id
    session[:pending_webauthn_started_at] = Time.current.to_i
    session[:pending_remember_me] = remember_me?

    # Store redirect URL if present
    if params[:rd].present?
      validated_url = validate_redirect_url(params[:rd])
      session[:webauthn_redirect_url] = validated_url if validated_url
    end

    begin
      # Generate authentication options
      # Decode the stored base64url credential IDs before passing to the gem
      credential_ids = user.webauthn_credentials.pluck(:external_id).map do |encoded_id|
        Base64.urlsafe_decode64(encoded_id)
      end

      # Ask for a PIN or biometric up front when this sign-in will need one, so
      # the browser prompts for it instead of letting a touch-only ceremony
      # complete and then be rejected by webauthn_verify.
      options = WebAuthn::Credential.options_for_get(
        allow: credential_ids,
        user_verification: passkey_must_verify_user?(user) ? "required" : "preferred"
      )

      # Store challenge in session
      session[:webauthn_challenge] = options.challenge

      render json: options
    rescue => e
      Rails.logger.error "WebAuthn challenge generation error: #{e.message}"
      render json: {error: "Failed to generate WebAuthn challenge"}, status: :internal_server_error
    end
  end

  def webauthn_verify
    # Get pending user from session
    user_id = session[:pending_webauthn_user_id]
    unless user_id && pending_fresh?(:pending_webauthn_started_at)
      session.delete(:pending_webauthn_user_id)
      session.delete(:pending_webauthn_started_at)
      render json: {error: "Session expired. Please try again."}, status: :unprocessable_entity
      return
    end

    user = User.find_by(id: user_id)
    unless user
      session.delete(:pending_webauthn_user_id)
      render json: {error: "Session expired. Please try again."}, status: :unprocessable_entity
      return
    end

    # Re-check account status: an admin may have disabled the account between the
    # password step and this passkey verification. Reject before creating a session.
    unless user.active?
      session.delete(:pending_webauthn_user_id)
      render json: {error: "Your account is not active."}, status: :unauthorized
      return
    end

    # Get the credential and assertion from params
    credential_data = params[:credential]
    if credential_data.blank?
      render json: {error: "Credential data is required"}, status: :unprocessable_entity
      return
    end

    # Get the challenge from session
    challenge = session.delete(:webauthn_challenge)

    if challenge.blank?
      render json: {error: "Invalid or expired session"}, status: :unprocessable_entity
      return
    end

    begin
      # Decode the credential response
      webauthn_credential = WebAuthn::Credential.from_get(credential_data)

      # Find the stored credential
      external_id = Base64.urlsafe_encode64(webauthn_credential.id)
      stored_credential = user.webauthn_credential_for(external_id)

      if stored_credential.nil?
        render json: {error: "Credential not found"}, status: :unprocessable_entity
        return
      end

      # Verify the assertion
      stored_public_key = Base64.urlsafe_decode64(stored_credential.public_key)
      webauthn_credential.verify(
        challenge,
        public_key: stored_public_key,
        sign_count: stored_credential.sign_count
      )

      # Clone detection: a non-advancing signature counter signals the credential
      # may have been copied. Reject the sign-in (do NOT create a session or update
      # the stored counter) and alert the user, per WebAuthn §6.1.1.
      if stored_credential.suspicious_sign_count?(webauthn_credential.sign_count)
        Rails.logger.warn "Suspicious WebAuthn sign count for user #{user.id}, credential #{stored_credential.id} (stored=#{stored_credential.sign_count}, presented=#{webauthn_credential.sign_count})"
        SecurityMailer.suspicious_passkey_used(user, nickname: stored_credential.display_name, **security_event_context).deliver_later
        render json: {error: "Passkey authentication could not be completed. Please contact support."}, status: :unprocessable_entity
        return
      end

      # CLN-02: whether the authenticator verified the user (PIN or biometric)
      # rather than merely being touched. A touch proves possession and nothing
      # else, so a touch-only passkey is one factor, not two.
      user_verified = webauthn_credential.response.authenticator_data.user_verified?

      # One factor is not enough for a user with 2FA. Enforced here, not just
      # requested in the challenge options, because the client can ignore that.
      if passkey_must_verify_user?(user) && !user_verified
        render json: {error: "This passkey isn't protected by a PIN or biometric, so it can't sign you in on its own. Sign in with your password, then use the passkey as your second step."}, status: :unprocessable_entity
        return
      end

      # Two factors: a passkey that verified the user, or any passkey used as
      # the second step after the password. Otherwise one, like a password.
      acr = (user_verified || password_accepted_for?(user)) ? "2" : "1"

      # Update credential usage
      stored_credential.update_usage!(
        sign_count: webauthn_credential.sign_count,
        ip_address: request.remote_ip,
        user_agent: request.user_agent,
        user_verified: user_verified
      )

      # Clean up session. Clear the pending TOTP user too: it marks the password
      # as checked, and left behind it would let a later touch-only passkey
      # sign-in in this browser skip the user-verification requirement.
      session.delete(:pending_webauthn_user_id)
      session.delete(:pending_webauthn_started_at)
      session.delete(:pending_totp_user_id)
      session.delete(:pending_totp_started_at)
      remember_me = session.delete(:pending_remember_me) || false
      if session[:webauthn_redirect_url].present?
        session[:return_to_after_authenticating] = session.delete(:webauthn_redirect_url)
      end

      start_new_session_for user, acr: acr, remember_me: remember_me

      render json: {
        success: true,
        redirect_to: after_authentication_url,
        message: "Signed in successfully with passkey"
      }
    rescue WebAuthn::Error => e
      Rails.logger.error "WebAuthn verification error: #{e.message}"
      # The exception text carries origin, RP ID and counter detail; log it, but
      # return a fixed string so the client learns nothing about the ceremony.
      render json: {error: "Passkey authentication failed."}, status: :unprocessable_entity
    rescue JSON::ParserError => e
      Rails.logger.error "WebAuthn JSON parsing error: #{e.message}"
      render json: {error: "Invalid credential format"}, status: :unprocessable_entity
    rescue => e
      Rails.logger.error "Unexpected WebAuthn verification error: #{e.class} - #{e.message}"
      render json: {error: "An unexpected error occurred"}, status: :internal_server_error
    end
  end

  private

  # A pending sign-in older than PENDING_SIGN_IN_TTL (or one set before this
  # timestamp existed) has to start again from the first step.
  def pending_fresh?(started_at_key)
    started_at = session[started_at_key]
    started_at.present? && Time.at(started_at.to_i) > PENDING_SIGN_IN_TTL.ago
  end

  def remember_me?
    ActiveModel::Type::Boolean.new.cast(params[:remember_me]) || false
  end

  # Where a completed 2FA step sends the browser, kept for as long as a pending
  # sign-in so that verify_totp can send a repeat of the form there too.
  def totp_destination
    session[:totp_signed_in_at] = Time.current.to_i
    session[:totp_signed_in_to] = after_authentication_url
  end

  # create sets pending_totp_user_id only once the password has been accepted;
  # the TOTP page then offers a passkey as an alternative to the code. Subject
  # to the same expiry as that page, or a stale password step would still count.
  def password_accepted_for?(user)
    session[:pending_totp_user_id] == user.id && pending_fresh?(:pending_totp_started_at)
  end

  # A user with 2FA, whether they turned it on or an admin requires it, must
  # present two factors. A passkey that verifies the user (PIN or biometric) is
  # two on its own; a touch-only one is enough just as the second step.
  def passkey_must_verify_user?(user)
    (user.totp_required? || user.totp_enabled?) && !password_accepted_for?(user)
  end

  def validate_redirect_url(url)
    return nil unless url.present?

    begin
      uri = URI.parse(url)

      # Only allow HTTP/HTTPS schemes
      return nil unless uri.is_a?(URI::HTTP) || uri.is_a?(URI::HTTPS)

      # Only allow HTTPS in production
      return nil unless Rails.env.development? || uri.scheme == "https"

      redirect_domain = uri.host.downcase
      return nil unless redirect_domain.present?

      # Check against our forward auth applications
      matching_app = Application.forward_auth.active.find do |app|
        app.matches_domain?(redirect_domain)
      end

      matching_app ? url : nil
    rescue URI::InvalidURIError
      nil
    end
  end

  def send_backchannel_logout_notifications(user)
    # Find all active OIDC consents for this user
    consents = OidcUserConsent.where(user: user).includes(:application)

    consents.each(&:send_backchannel_logout)

    Rails.logger.info "SessionsController: Enqueued #{consents.count} backchannel logout notifications for user #{user.id}"
  rescue => e
    # Log error but don't block logout
    Rails.logger.error "SessionsController: Failed to enqueue backchannel logout: #{e.class} - #{e.message}"
  end
end
