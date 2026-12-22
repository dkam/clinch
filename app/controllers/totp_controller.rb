class TotpController < ApplicationController
  # Enrolment, and the backup codes that follow it, are also open to someone
  # whose administrator requires 2FA before they may have a session at all.
  # See Authentication#begin_required_totp_setup.
  allow_unauthenticated_access only: [:new, :create, :backup_codes, :complete_setup]
  before_action :set_user
  # Someone enrolling because 2FA is required has just entered their password.
  require_recent_authentication only: [:new, :create], unless: -> { @forced_setup }
  before_action :redirect_if_totp_enabled, only: [:new, :create]
  before_action :require_totp_enabled, only: [:backup_codes, :verify_password, :destroy]

  # GET /totp/new - Show QR code to set up TOTP
  def new
    @totp_setup_required = @forced_setup

    # Generate TOTP secret but don't save yet
    @totp_secret = ROTP::Base32.random
    @provisioning_uri = ROTP::TOTP.new(@totp_secret, issuer: "Clinch").provisioning_uri(@user.email_address)

    # Hold the secret server-side until the user confirms it with a valid code,
    # so an attacker with session access cannot substitute one they control.
    session[:pending_totp_secret] = @totp_secret

    # Generate QR code
    require "rqrcode"
    @qr_code = RQRCode::QRCode.new(@provisioning_uri)
  end

  # POST /totp - Verify TOTP code and enable 2FA
  def create
    totp_secret = session[:pending_totp_secret]
    code = params[:code]

    unless totp_secret
      redirect_to new_totp_path, alert: "Your TOTP setup session expired. Please start again."
      return
    end

    # Verify the code works
    totp = ROTP::TOTP.new(totp_secret)
    if totp.verify(code, drift_behind: 30, drift_ahead: 30)
      # Save the secret and generate backup codes
      @user.totp_secret = totp_secret
      plain_codes = @user.send(:generate_backup_codes) # Use private method from User model
      @user.save!

      session.delete(:pending_totp_secret)
      TotpMailer.enabled(@user).deliver_later
      audit "turned on two-factor authentication", actor: @user

      # Store plain codes temporarily in session for display after redirect
      session[:temp_backup_codes] = plain_codes

      if @forced_setup
        # complete_setup signs them in only if they enrolled in this browser.
        session[:totp_setup_completed_by] = @user.id
        redirect_to backup_codes_totp_path, notice: "Two-factor authentication has been enabled successfully! Save these backup codes, then you'll be signed in."
      else
        # Regular setup from profile
        redirect_to backup_codes_totp_path, notice: "Two-factor authentication has been enabled successfully! Save these backup codes now."
      end
    else
      redirect_to new_totp_path, alert: "Invalid verification code. Please try again."
    end
  end

  # GET /totp/backup_codes - Show backup codes (requires password)
  def backup_codes
    # Check if we have temporary codes from TOTP setup
    if session[:temp_backup_codes].present?
      @backup_codes = session[:temp_backup_codes]
      session.delete(:temp_backup_codes) # Clear after use

      @auto_signin_pending = @forced_setup
      allow_destination_in_csp if @auto_signin_pending
    else
      # This will be shown after password verification for existing users
      # Since we can't display BCrypt hashes, redirect to regenerate
      redirect_to regenerate_backup_codes_totp_path
    end
  end

  # POST /totp/verify_password - Verify password before showing backup codes
  def verify_password
    if password_confirmed?(@user, params[:password])
      redirect_to backup_codes_totp_path
    else
      redirect_to profile_path, alert: password_refusal(@user, "Incorrect password.")
    end
  end

  # GET /totp/regenerate_backup_codes - Regenerate backup codes (requires password)
  def regenerate_backup_codes
    # This will be shown after password verification
  end

  # POST /totp/regenerate_backup_codes - Actually regenerate backup codes
  def create_new_backup_codes
    unless password_confirmed?(@user, params[:password])
      redirect_to regenerate_backup_codes_totp_path, alert: password_refusal(@user, "Incorrect password.")
      return
    end

    # Generate new backup codes and store BCrypt hashes
    plain_codes = @user.send(:generate_backup_codes)
    @user.save!
    SecurityMailer.backup_codes_regenerated(@user, **security_event_context).deliver_later
    audit "made new backup codes"

    # Store plain codes temporarily in session for display
    session[:temp_backup_codes] = plain_codes

    redirect_to backup_codes_totp_path, notice: "New backup codes have been generated. Save them now!"
  end

  # POST /totp/complete_setup - Complete forced TOTP setup and sign in
  def complete_setup
    return redirect_to(profile_path) unless @forced_setup
    return redirect_to(new_totp_path) unless session[:totp_setup_completed_by] == @user.id

    clear_pending_totp_setup

    # Password, then a code from the authenticator they just enrolled.
    start_new_session_for @user, with: "a password and a new authenticator", acr: "2"
    redirect_to after_authentication_url, notice: "Two-factor authentication enabled. Signed in successfully.", allow_other_host: true
  end

  # DELETE /totp - Disable TOTP (requires password)
  def destroy
    unless password_confirmed?(@user, params[:password])
      redirect_to profile_path, alert: password_refusal(@user, "Incorrect password. Could not disable 2FA.")
      return
    end

    # Prevent disabling if admin requires TOTP
    if @user.totp_required?
      redirect_to profile_path, alert: "Two-factor authentication is required by your administrator and cannot be disabled."
      return
    end

    @user.disable_totp!
    SecurityMailer.totp_disabled(@user, **security_event_context).deliver_later
    audit "turned off two-factor authentication"
    redirect_to profile_path, notice: "Two-factor authentication has been disabled."
  end

  private

  def set_user
    if resume_session
      @user = Current.session.user
    elsif (@user = pending_totp_setup_user)
      @forced_setup = true
    else
      request_authentication
    end
  end

  def redirect_if_totp_enabled
    return unless @user.totp_enabled?

    if @forced_setup
      # Someone enrolled since the password step, so this is an ordinary
      # sign-in now, and must not replace the authenticator they set up.
      clear_pending_totp_setup
      redirect_to signin_path, alert: "Two-factor authentication is already set up. Please sign in."
    else
      redirect_to profile_path, alert: "Two-factor authentication is already enabled."
    end
  end

  def require_totp_enabled
    unless @user.totp_enabled?
      redirect_to profile_path, alert: "Two-factor authentication is not enabled."
    end
  end
end
