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
      @available_users = User.order(:email_address)
      @available_applications = Application.order(:name)
    end

    def create
      create_params = group_params

      # Parse custom_claims JSON if provided
      if create_params[:custom_claims].present?
        begin
          create_params[:custom_claims] = JSON.parse(create_params[:custom_claims])
        rescue JSON::ParserError
          @group = Group.new
          @group.errors.add(:custom_claims, "must be valid JSON")
          @available_users = User.order(:email_address)
          @available_applications = Application.order(:name)
          render :new, status: :unprocessable_entity
          return
        end
      else
        # If empty or blank, set to empty hash (NOT NULL constraint)
        create_params[:custom_claims] = {}
      end

      @group = Group.new(create_params)
      admin_before = admin_user_ids

      if @group.save
        # Handle user assignments
        if params[:group][:user_ids].present?
          user_ids = params[:group][:user_ids].reject(&:blank?)
          @group.users = User.where(id: user_ids)
        end

        # Handle application assignments
        if params[:group][:application_ids].present?
          application_ids = params[:group][:application_ids].reject(&:blank?)
          @group.applications = Application.where(id: application_ids)
        end

        notify_admin_access_delta(admin_before, fallback_group: @group)
        log_admin_action("created group", @group, {"admin" => @group.admin?, **membership_changes({}, memberships(@group))})
        redirect_to admin_group_path(@group), notice: "Group created successfully."
      else
        @available_users = User.order(:email_address)
        @available_applications = Application.order(:name)
        render :new, status: :unprocessable_entity
      end
    end

    def edit
      @available_users = User.order(:email_address)
      @available_applications = Application.order(:name)
    end

    def update
      update_params = group_params
      admin_before = admin_user_ids
      before = memberships(@group)

      # Parse custom_claims JSON if provided
      if update_params[:custom_claims].present?
        begin
          update_params[:custom_claims] = JSON.parse(update_params[:custom_claims])
        rescue JSON::ParserError
          @group.errors.add(:custom_claims, "must be valid JSON")
          @available_users = User.order(:email_address)
          @available_applications = Application.order(:name)
          render :edit, status: :unprocessable_entity
          return
        end
      else
        # If empty or blank, set to empty hash (NOT NULL constraint)
        update_params[:custom_claims] = {}
      end

      saved = Group.transaction do
        next false unless @group.update(update_params)

        # Handle user assignments
        if params[:group][:user_ids].present?
          user_ids = params[:group][:user_ids].reject(&:blank?)
          @group.users = User.where(id: user_ids)
        else
          @group.users = []
        end

        # Handle application assignments
        if params[:group][:application_ids].present?
          application_ids = params[:group][:application_ids].reject(&:blank?)
          @group.applications = Application.where(id: application_ids)
        else
          @group.applications = []
        end

        keeps_own_admin_access? || raise(ActiveRecord::Rollback)
      end

      if saved
        notify_admin_access_delta(admin_before, fallback_group: @group)
        log_admin_update("updated group", @group, before)
        redirect_to admin_group_path(@group), notice: "Group updated successfully."
      else
        @available_users = User.order(:email_address)
        @available_applications = Application.order(:name)
        render :edit, status: :unprocessable_entity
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
