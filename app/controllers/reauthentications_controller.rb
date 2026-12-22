# Confirms the signed-in user's password before something that matters more than
# usual. See RecentAuthentication.
class ReauthenticationsController < ApplicationController
  def new
  end

  def create
    user = Current.session.user

    if password_confirmed?(user, params[:password])
      note_authentication
      refused = session.delete(:change_awaiting_reauthentication)
      redirect_to session.delete(:return_to_after_reauthenticating) || root_path,
        alert: ("Password confirmed. Your change wasn't made, so please make it again." if refused)
    else
      flash.now[:alert] = password_refusal(user, "Incorrect password.")
      render :new, status: :unprocessable_entity
    end
  end
end
