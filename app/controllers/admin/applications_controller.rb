module Admin
  class ApplicationsController < BaseController
    before_action :set_application, only: [:show, :edit, :update, :destroy, :regenerate_credentials]

    def index
      @applications = Application.order(created_at: :desc).includes(:allowed_groups)

      # Distinct active users that have access to each app, preloaded to avoid N+1.
      @user_count_by_app = User.where(status: User.statuses[:active])
        .joins(groups: :applications)
        .group("applications.id")
        .distinct
        .count("users.id")

      # Top-of-page summary
      @total_users_with_access = User.where(status: User.statuses[:active])
        .joins(groups: :applications)
        .distinct
        .count("users.id")
      @total_groups_granting_access = Group.joins(:applications).distinct.count
    end

    def show
      @allowed_groups = @application.allowed_groups
      @users_with_access = User.where(status: User.statuses[:active])
        .joins(groups: :applications)
        .where(applications: {id: @application.id})
        .distinct
        .includes(:groups)
        .order(:email_address)

      # Only forward auth apps can have keys (ApiKey validates as much), so this
      # stays nil for OIDC apps and the panel does not render.
      if @application.forward_auth?
        @api_keys = @application.api_keys.includes(:user).order(created_at: :desc)
      end
    end

    def new
      @application = Application.new
      @available_groups = Group.order(:name)
    end

    def create
      @application = Application.new(application_params)
      @available_groups = Group.order(:name)

      if @application.save
        # Handle group assignments
        if params[:application][:group_ids].present?
          group_ids = params[:application][:group_ids].reject(&:blank?)
          @application.allowed_groups = Group.where(id: group_ids)
        end

        # Get the plain text client secret to show one time (confidential clients only)
        client_secret = nil
        if @application.oidc? && @application.confidential_client?
          client_secret = @application.generate_new_client_secret!
        end

        log_admin_action("created application", @application,
          {"type" => @application.app_type, "domain" => @application.domain_pattern, **membership_changes({}, memberships(@application))}.compact_blank)
        flash[:notice] = "Application created successfully."
        if @application.oidc?
          flash[:client_id] = @application.client_id
          flash[:client_secret] = client_secret if client_secret
          flash[:public_client] = true if @application.public_client?
        end

        redirect_to admin_application_path(@application)
      else
        @chosen_group_ids = chosen_group_ids
        render :new, status: :unprocessable_entity
      end
    end

    def edit
      @available_groups = Group.order(:name)
    end

    def update
      before = memberships(@application)
      if @application.update(application_params)
        # Handle group assignments
        if params[:application][:group_ids].present?
          group_ids = params[:application][:group_ids].reject(&:blank?)
          @application.allowed_groups = Group.where(id: group_ids)
        else
          @application.allowed_groups = []
        end

        icons = %w[icon icon_dark].select { |name| params[:application][name].present? }
        log_admin_update("updated application", @application, before, icons.to_h { |name| [name, "changed"] })
        redirect_to admin_application_path(@application), notice: "Application updated successfully."
      else
        @available_groups = Group.order(:name)
        @chosen_group_ids = chosen_group_ids
        render :edit, status: :unprocessable_entity
      end
    end

    def destroy
      @application.destroy
      log_admin_action("deleted application", @application)
      redirect_to admin_applications_path, notice: "Application deleted successfully."
    end

    def regenerate_credentials
      if @application.oidc?
        # Generate new client ID (always)
        new_client_id = SecureRandom.urlsafe_base64(32)
        @application.update!(client_id: new_client_id)

        log_admin_action("regenerated credentials for application", @application)
        flash[:notice] = "Credentials regenerated successfully."
        flash[:client_id] = @application.client_id

        # Generate new client secret only for confidential clients
        if @application.confidential_client?
          client_secret = @application.generate_new_client_secret!
          flash[:client_secret] = client_secret
        else
          flash[:public_client] = true
        end

        redirect_to admin_application_path(@application)
      else
        redirect_to admin_application_path(@application), alert: "Only OIDC applications have credentials."
      end
    end

    private

    def set_application
      @application = Application.find(params[:id])
    end

    # The groups ticked in a form that's shown again with errors. They aren't on
    # the application yet, and saving it without them would leave them out.
    def chosen_group_ids
      Array(params[:application][:group_ids]).compact_blank.map(&:to_i)
    end

    def application_params
      permitted = params.require(:application).permit(
        :name, :slug, :app_type, :active, :redirect_uris, :allowed_resources, :description, :metadata,
        :domain_pattern, :landing_url, :access_token_ttl, :refresh_token_ttl, :id_token_ttl,
        :access_token_format,
        :icon, :icon_dark, :backchannel_logout_uri, :is_public_client, :require_pkce, :skip_consent,
        :accept_access_tokens
      )

      # Handle headers_config - it comes as a JSON string from the text area
      if params[:application][:headers_config].present?
        begin
          permitted[:headers_config] = JSON.parse(params[:application][:headers_config])
        rescue JSON::ParserError
          permitted[:headers_config] = {}
        end
      end

      # Remove client_secret from params if present (shouldn't be updated via form)
      permitted.delete(:client_secret)
      permitted
    end
  end
end
