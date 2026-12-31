module Admin
  class UsersController < BaseController
    before_action :set_user, only: [:show, :edit, :update, :destroy, :resend_invitation, :update_application_claims, :delete_application_claims]

    def index
      @users = User.order(created_at: :desc)
    end

    def show
      @accessible_applications = Application.where(active: true)
        .joins(:allowed_groups)
        .where(groups: {id: @user.groups})
        .distinct
        .includes(:allowed_groups)
        .order(:name)
      @recent_events = AuditEvent.about(@user).newest_first.limit(8)
    end

    def new
      @user = User.new
      load_choices
    end

    def create
      @user = User.new(user_params)
      @user.password = SecureRandom.alphanumeric(16) if user_params[:password].blank?
      @user.status = :pending_invitation
      @user.skip_auto_assign = params[:auto_assign] == "0"

      if @user.save
        # As well as the default groups, which saving has just added
        assign_groups(@user, @user.groups | chosen_groups)
        InvitationsMailer.invite_user(@user).deliver_later
        log_admin_action("created user", @user, membership_changes({}, memberships(@user)))
        redirect_to admin_users_path, notice: "User created successfully. Invitation email sent to #{@user.email_address}."
      else
        show_again :new
      end
    end

    def edit
      load_choices
    end

    def update
      old_email = @user.email_address
      before = memberships(@user)

      @user.assign_attributes(user_params)
      if keeps_own_access? && @user.save
        end_sessions_after_password_change(@user) if @user.saved_change_to_password_digest?
        assign_groups(@user, chosen_groups) if groups_sent?
        notify_email_change(@user, old_email)
        log_admin_update("updated user", @user, before)
        redirect_to admin_users_path, notice: "User updated successfully."
      else
        show_again :edit
      end
    end

    def resend_invitation
      unless @user.pending_invitation?
        redirect_to admin_users_path, alert: "Cannot send invitation. User is not pending invitation."
        return
      end

      InvitationsMailer.invite_user(@user).deliver_later
      log_admin_action("invited again", @user)
      redirect_to admin_users_path, notice: "Invitation email resent to #{@user.email_address}."
    end

    def destroy
      # Prevent admin from deleting themselves
      if @user == Current.session.user
        redirect_to admin_users_path, alert: "You cannot delete your own account."
        return
      end

      @user.destroy
      log_admin_action("deleted user", @user)
      redirect_to admin_users_path, notice: "User deleted successfully."
    end

    # POST /admin/users/:id/update_application_claims
    def update_application_claims
      application = Application.find(params[:application_id])
      app_claim = @user.application_user_claims.find_or_initialize_by(application: application)
      app_claim.custom_claims = params[:custom_claims]

      if app_claim.save
        log_admin_action("set application claims for", @user, "application" => application.name, "claims" => app_claim.custom_claims)
        redirect_to edit_admin_user_path(@user), notice: "App-specific claims updated for #{application.name}."
      else
        @refused_claim = app_claim
        load_choices
        flash.now[:alert] = "Claims for #{application.name} not saved: #{app_claim.errors.full_messages.to_sentence}"
        render :edit, status: :unprocessable_entity
      end
    end

    # DELETE /admin/users/:id/delete_application_claims
    def delete_application_claims
      application = Application.find(params[:application_id])
      app_claim = @user.application_user_claims.find_by(application: application)

      if app_claim&.destroy
        log_admin_action("removed application claims from", @user, "application" => application.name)
        redirect_to edit_admin_user_path(@user), notice: "App-specific claims removed for #{application.name}."
      else
        redirect_to edit_admin_user_path(@user), alert: "No claims found to remove."
      end
    end

    private

    def set_user
      @user = User.find(params[:id])
    end

    # A blank password keeps the current one, or has one made up.
    def user_params
      permitted = params.require(:user).permit(:email_address, :username, :name, :password, :status, :totp_required, :custom_claims)
      permitted.delete(:password) if permitted[:password].blank?
      permitted
    end

    def load_choices
      @available_groups = Group.order(:name)
      @applications = Application.active.order(:name)
    end

    # The form with its errors, ticked as it was sent
    def show_again(form)
      load_choices
      @chosen_group_ids = chosen_ids(:user, :group_ids) if groups_sent?
      render form, status: :unprocessable_entity
    end

    def chosen_groups
      Group.where(id: chosen_ids(:user, :group_ids))
    end

    # The form always sends its groups, even with none ticked. A request that
    # doesn't mention them leaves them alone.
    def groups_sent?
      params[:user].key?(:group_ids)
    end

    # Disabling yourself would end your own session, and leaving your last
    # administrators group your access. If you were the only administrator,
    # nobody could undo either without a Rails console. Asked before anything is
    # saved, so that a refused form changes nothing.
    def keeps_own_access?
      return true unless @user == Current.session.user

      @user.errors.add(:base, "you cannot disable your own account") unless @user.active?
      if groups_sent? && chosen_groups.none?(&:admin?)
        @user.errors.add(:base, "you cannot remove yourself from all administrator groups")
      end
      @user.errors.none?
    end

    def assign_groups(user, groups)
      admin_before = admin_user_ids
      left_behind = user.groups.find(&:admin?)
      user.groups = groups
      notify_admin_access_delta(admin_before, fallback_group: left_behind)
    end

    # As when a user changes their own (ProfilesController): whoever was signed
    # in with the old password is signed out, and the user is told. An admin
    # changing theirs keeps the session they are using.
    def end_sessions_after_password_change(user)
      user.sessions.where.not(id: Current.session.id).destroy_all
      SecurityMailer.password_changed(user, **security_event_context).deliver_later
    end

    # An admin can rewrite the address a user is identified by. That address is
    # what password resets go to and what ForwardAuth apps downstream key on, so
    # changing it for someone is an account takeover if it is not theirs. The
    # user doing it to themselves is notified (ProfilesController); doing it on
    # their behalf has to notify as well, or the most consequential mutation in
    # the product is the only silent one.
    def notify_email_change(user, old_email)
      new_email = user.email_address
      return if old_email == new_email

      context = security_event_context
      [old_email, new_email].uniq.each do |recipient|
        SecurityMailer.email_address_changed(
          user, recipient: recipient, old_email: old_email, new_email: new_email, **context
        ).deliver_later
      end

      # The admin's word sets the address but does not verify it (CLN-07); the
      # new address confirms itself before relying parties are told it is verified.
      EmailConfirmationsMailer.confirm(user).deliver_later
    end
  end
end
