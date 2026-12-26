class PasswordsController < ApplicationController
  allow_unauthenticated_access
  before_action :set_user_by_token, only: %i[edit update]
  rate_limit to: 10, within: 3.minutes, only: :create, name: "request", with: -> { redirect_to new_password_path, alert: "Try again later." }
  rate_limit to: 10, within: 10.minutes, only: :update, name: "update", with: -> { redirect_to new_password_path, alert: "Too many attempts. Try again later." }

  def new
  end

  def create
    if (user = User.find_by(email_address: params[:email_address]))
      PasswordsMailer.reset(user).deliver_later
      audit "asked for a password reset for", user, actor: nil
    end

    redirect_to signin_path, notice: "Password reset instructions sent (if user with that email address exists)."
  end

  def edit
    @passkeys = removable_passkeys.order(:created_at)
    @api_keys = @user.api_keys.active.includes(:application).order(:created_at)
  end

  def update
    # has_secure_password ignores an empty password, and would report success
    # with the old one still in place.
    if params[:password].blank?
      redirect_to edit_password_path(params[:token]), alert: "Enter a new password."
      return
    end

    if @user.update(params.permit(:password, :password_confirmation))
      remove_chosen_credentials
      SecurityMailer.password_changed(@user, **security_event_context).deliver_later
      audit "reset their password", actor: @user
      @user.sessions.destroy_all
      redirect_to signin_path, notice: "Password has been reset."
    else
      redirect_to edit_password_path(params[:token]), alert: "Passwords did not match."
    end
  end

  private

  # Whoever knew the old password could have added a passkey or an API key, and
  # neither depends on the password. The form lists them, to remove any that
  # the user doesn't recognise.
  def remove_chosen_credentials
    context = security_event_context

    removable_passkeys.where(id: Array(params[:remove_passkey_ids])).each do |passkey|
      passkey.destroy!
      SecurityMailer.passkey_removed(@user, nickname: passkey.nickname, **context).deliver_later
      audit "removed passkey", passkey, actor: @user
    end

    @user.api_keys.active.where(id: Array(params[:revoke_api_key_ids])).each do |key|
      key.event_context = {actor: @user, ip: request.remote_ip, user_agent: request.user_agent}
      key.revoke!
      SecurityMailer.api_key_revoked(@user, name: key.name, **context).deliver_later
      audit "revoked API key", key, actor: @user
    end
  end

  # Someone who must sign in with a passkey can't be let off by whoever reads
  # their email: without one, the new password alone would do.
  def removable_passkeys
    @user.webauthn_required? ? @user.webauthn_credentials.none : @user.webauthn_credentials
  end

  def set_user_by_token
    @user = User.find_by_token_for(:password_reset, params[:token])
    redirect_to new_password_path, alert: "Password reset link is invalid or has expired." if @user.nil?
  rescue ActiveSupport::MessageVerifier::InvalidSignature
    redirect_to new_password_path, alert: "Password reset link is invalid or has expired."
  end
end
