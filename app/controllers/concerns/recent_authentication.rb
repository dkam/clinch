# Adding a way into an account (an API key, a passkey, an authenticator), or
# changing anything in the admin area, asks for the password again unless the
# user signed in, or confirmed it, within REAUTHENTICATION_WINDOW. This keeps a
# copied session cookie from turning into access that outlives the session.
#
# The time is kept in the Rails session, not on the Session record: someone
# replaying the session cookie gets a fresh Rails session without it. It names
# the session it was noted for, or signing in to an account of one's own and
# then swapping in another's session cookie would pass for having confirmed
# that other account's password.
module RecentAuthentication
  extend ActiveSupport::Concern

  REAUTHENTICATION_WINDOW = 15.minutes

  class_methods do
    def require_recent_authentication(**options)
      before_action :require_recent_authentication, **options
    end
  end

  private

  def note_authentication
    session[:authenticated_at] = Time.current.to_i
    session[:authenticated_session_id] = Current.session.id
  end

  def recently_authenticated?
    return false unless Current.session && session[:authenticated_session_id] == Current.session.id

    authenticated_at = session[:authenticated_at]
    authenticated_at.present? && Time.at(authenticated_at.to_i) > REAUTHENTICATION_WINDOW.ago
  end

  def require_recent_authentication
    return if recently_authenticated?
    return ask_for_password_in_page if turbo_form_submission?

    session[:return_to_after_reauthenticating] = request.get? ? request.fullpath : local_referer_path

    if json_request?
      render json: {error: "Confirm your password to continue", reauthenticate_url: new_reauthentication_path}, status: :forbidden
    else
      # Confirming the password doesn't make the change that was refused, and
      # landing back on the page it was made from would look as if it had.
      session[:change_awaiting_reauthentication] = !request.get?
      redirect_to new_reauthentication_path
    end
  end

  # Going to another page for the password would lose what had been filled in,
  # and a file chosen in a form can't be put back by any server. So a form asks
  # over the page it's on, and is sent again once the password is confirmed: see
  # reauthentication_controller.js. Nothing of the refused change is kept here.
  def ask_for_password_in_page
    render turbo_stream: turbo_stream.update("reauthentication", partial: "reauthentications/dialog"), status: :forbidden
  end

  # Turbo says it takes streams when it sends a form, but not when it follows a
  # link. A browser without JavaScript never does.
  def turbo_form_submission?
    !request.get? && !request.head? && request.format&.turbo_stream?
  end

  # Checks the signed-in user's password before something that needs it, against
  # the same per-account budget as signing in: each is a guess at one password,
  # and anyone holding the session could otherwise make as many as they liked.
  def password_confirmed?(user, password)
    return false if SignInThrottle.blocked?(:password, user.email_address)

    if user.authenticate(password.to_s)
      SignInThrottle.clear(:password, user.email_address)
      true
    else
      SignInThrottle.record_failure(:password, user.email_address)
      audit "failed to confirm their password"
      false
    end
  end

  # What to say when it isn't: `wrong`, unless no guesses are left.
  def password_refusal(user, wrong)
    SignInThrottle.blocked?(:password, user.email_address) ? SignInThrottle::MESSAGE : wrong
  end

  # Where a form or script was submitted from, so the user lands back there,
  # but only if it's a page on this host.
  def local_referer_path
    uri = URI.parse(request.referer.to_s)
    uri.path if uri.host == request.host && uri.path.to_s.start_with?("/")
  rescue URI::InvalidURIError
    nil
  end
end
