module Admin
  class GroupsController < BaseController
    before_action :set_group, only: [:show, :edit, :update, :destroy]

    def index
      @groups = Group.order(:name)
    end

    def show
      @members = @group.users.order(:email_address)
      @applications = @group.applications.order(:name)
      @available_users = User.where.not(id: @members.pluck(:id)).order(:email_address)
    end

    def new
      @group = Group.new
      load_choices
    end

    def create
      @group = Group.new(group_params)
      admin_before = admin_user_ids

      if @group.save
        assign_members_and_applications
        notify_admin_access_delta(admin_before, fallback_group: @group)
        log_admin_action("created group", @group, {"admin" => @group.admin?, **membership_changes({}, memberships(@group))})
        redirect_to admin_group_path(@group), notice: "Group created successfully."
      else
        show_again :new
      end
    end

    def edit
      load_choices
    end

    def update
      admin_before = admin_user_ids
      before = memberships(@group)

      saved = Group.transaction do
        next false unless @group.update(group_params)

        assign_members_and_applications
        keeps_own_admin_access? || raise(ActiveRecord::Rollback)
      end

      if saved
        notify_admin_access_delta(admin_before, fallback_group: @group)
        log_admin_update("updated group", @group, before)
        redirect_to admin_group_path(@group), notice: "Group updated successfully."
      else
        show_again :edit
      end
    end

    def destroy
      admin_before = admin_user_ids
      before = memberships(@group)
      destroyed = Group.transaction do
        next false unless @group.destroy

        keeps_own_admin_access? || raise(ActiveRecord::Rollback)
      end

      unless destroyed
        redirect_to admin_group_path(@group), alert: "Group not deleted: #{@group.errors.full_messages.to_sentence}"
        return
      end

      notify_admin_access_delta(admin_before, fallback_group: @group)
      log_admin_action("deleted group", @group, {"admin" => @group.admin?, **membership_changes(before, {})})
      redirect_to admin_groups_path, notice: "Group deleted successfully."
    end

    private

    def set_group
      @group = Group.find(params[:id])
    end

    def load_choices
      @available_users = User.order(:email_address)
      @available_applications = Application.order(:name)
    end

    # The form with its errors, ticked as it was sent
    def show_again(form)
      load_choices
      @chosen_user_ids = chosen_ids(:group, :user_ids)
      @chosen_application_ids = chosen_ids(:group, :application_ids)
      render form, status: :unprocessable_entity
    end

    def assign_members_and_applications
      @group.users = User.where(id: chosen_ids(:group, :user_ids))
      @group.applications = Application.where(id: chosen_ids(:group, :application_ids))
    end

    # Whether, with a change applied but not yet committed, the admin making it
    # is still an administrator. Taking away your own access, by unticking
    # admin, leaving the group or deleting it, is refused: you couldn't undo it,
    # and if you were the only administrator, nobody could.
    def keeps_own_admin_access?
      return true if admin_user_ids.include?(Current.session.user.id)

      @group.errors.add(:base, "you cannot remove your own administrator access")
      false
    end

    def group_params
      params.require(:group).permit(:name, :description, :custom_claims, :auto_assign, :admin)
    end
  end
end
