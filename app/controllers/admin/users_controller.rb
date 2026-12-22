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
      @available_groups = Group.order(:name)
    end

    def create
      @user = User.new(user_params)
      @user.password = SecureRandom.alphanumeric(16) if user_params[:password].blank?
      @user.status = :pending_invitation
      @user.skip_auto_assign = true if params[:auto_assign] == "0"

      if @user.save
        assign_groups_from_params(@user)
        InvitationsMailer.invite_user(@user).deliver_later
        log_admin_action("created user", @user, membership_changes({}, memberships(@user)))
        redirect_to admin_users_path, notice: "User created successfully. Invitation email sent to #{@user.email_address}."
      else
        @available_groups = Group.order(:name)
        render :new, status: :unprocessable_entity
      end
    end

    def edit
      @applications = Application.active.order(:name)
      @available_groups = Group.order(:name)
    end

    def update
      update_params = user_params
      old_email = @user.email_address
      before = memberships(@user)

      # Disabling yourself would end your own session, and if you were the only
      # administrator, nobody could undo it without a Rails console.
      if @user == Current.session.user && update_params.key?(:status) && update_params[:status] != "active"
        @user.errors.add(:base, "you cannot disable your own account")
        @applications = Application.active.order(:name)
        @available_groups = Group.order(:name)
        render :edit, status: :unprocessable_entity
        return
      end

      # Only update password if provided
      update_params.delete(:password) if update_params[:password].blank?

      # Parse custom_claims JSON if provided
      if update_params[:custom_claims].present?
        begin
          update_params[:custom_claims] = JSON.parse(update_params[:custom_claims])
        rescue JSON::ParserError
          @user.errors.add(:custom_claims, "must be valid JSON")
          @applications = Application.active.order(:name)
          @available_groups = Group.order(:name)
          render :edit, status: :unprocessable_entity
          return
        end
      else
        # If empty or blank, set to empty hash (NOT NULL constraint)
        update_params[:custom_claims] = {}
      end

      if @user.update(update_params)
        end_sessions_after_password_change(@user) if @user.saved_change_to_password_digest?
        unless assign_groups_from_params(@user)
          @applications = Application.active.order(:name)
          @available_groups = Group.order(:name)
          render :edit, status: :unprocessable_entity
          return
        end
        notify_email_change(@user, old_email)
        log_admin_update("updated user", @user, before)
        redirect_to admin_users_path, notice: "User updated successfully."
      else
        @applications = Application.active.order(:name)
        @available_groups = Group.order(:name)
        render :edit, status: :unprocessable_entity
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

      claims_json = params[:custom_claims].presence || "{}"
      begin
        claims = JSON.parse(claims_json)
      rescue JSON::ParserError
        redirect_to edit_admin_user_path(@user), alert: "Invalid JSON format for claims."
        return
      end

      app_claim = @user.application_user_claims.find_or_initialize_by(application: application)
      app_claim.custom_claims = claims

      if app_claim.save
        log_admin_action("set application claims for", @user, "application" => application.name, "claims" => claims)
        redirect_to edit_admin_user_path(@user), notice: "App-specific claims updated for #{application.name}."
      else
        error_message = app_claim.errors.full_messages.join(", ")
        redirect_to edit_admin_user_path(@user), alert: "Failed to update claims: #{error_message}"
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

    def user_params
      params.require(:user).permit(:email_address, :username, :name, :password, :status, :totp_required, :custom_claims)
    end

    # Apply group_ids from the form, with a guard preventing self-demotion when
    # the user is the last member of the last admin group. Returns true on
    # success, false if a guard fired (caller should re-render).
    def assign_groups_from_params(user)
      return true unless params[:user].key?(:group_ids)

      raw_ids = Array(params[:user][:group_ids]).reject(&:blank?).map(&:to_i)
      new_groups = Group.where(id: raw_ids)

      if user == Current.session.user
        losing_admin = user.groups.where(admin: true).any? && new_groups.none?(&:admin?)
        if losing_admin
          user.errors.add(:base, "you cannot remove yourself from all administrator groups")
          return false
        end
      end

      admin_before = admin_user_ids
      left_behind = user.groups.find(&:admin?)
      user.groups = new_groups
      notify_admin_access_delta(admin_before, fallback_group: left_behind)
      true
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
