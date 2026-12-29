# Confirms the signed-in user's password before something that matters more than
# usual. See RecentAuthentication.
class ReauthenticationsController < ApplicationController
  def new
  end

  def create
    user = Current.session.user

    if password_confirmed?(user, params[:password])
      note_authentication
      # The page is still there, and sends its form again when it hears this.
      return head :no_content if asked_in_page?

      refused = session.delete(:change_awaiting_reauthentication)
      redirect_to session.delete(:return_to_after_reauthenticating) || root_path,
        alert: ("Password confirmed. Your change wasn't made, so please make it again." if refused)
    else
      refusal = password_refusal(user, "Incorrect password.")

      if asked_in_page?
        render turbo_stream: turbo_stream.update("reauthentication_error", refusal), status: :unprocessable_entity
      else
        flash.now[:alert] = refusal
        render :new, status: :unprocessable_entity
      end
    end
  end

  private

  # By reauthentications/_dialog, over the form that was refused, and not on the
  # page that `new` shows.
  def asked_in_page?
    params[:in_page].present?
  end
end
