class ApiKeysController < ApplicationController
  before_action :set_api_key, only: [:show, :edit, :update, :destroy]
  before_action :require_live_key, only: [:edit, :update]
  # Editing can add groups to a key that is already out in the world, so it
  # asks for the password as making a key does.
  require_recent_authentication only: [:new, :create, :edit, :update]

  def index
    @api_keys = Current.session.user.api_keys.includes(:application, :groups).order(created_at: :desc)
  end

  def new
    @api_key = ApiKey.new
    @applications = forward_auth_apps_for_user
    @groups = user_groups
  end

  def create
    @api_key = Current.session.user.api_keys.build(api_key_params)
    @api_key.event_context = event_context

    if @api_key.save
      SecurityMailer.api_key_created(Current.session.user, name: @api_key.name, **security_event_context).deliver_later
      audit "created API key", @api_key, application: @api_key.application.name
      flash[:api_key_token] = @api_key.plaintext_token
      redirect_to api_key_path(@api_key)
    else
      @applications = forward_auth_apps_for_user
      @groups = user_groups
      render :new, status: :unprocessable_entity
    end
  end

  # The key's details and history. Straight after creation it also shows the
  # token, the only time it is ever shown.
  def show
    @plaintext_token = flash[:api_key_token]
  end

  def edit
    @groups = user_groups
  end

  def update
    @api_key.event_context = event_context
    changes = @api_key.update_with_history(
      name: api_key_update_params[:name],
      group_ids: api_key_update_params[:group_ids] || []
    )

    if changes.nil?
      @groups = user_groups
      render :edit, status: :unprocessable_entity
    elsif changes.empty?
      redirect_to api_key_path(@api_key), notice: "Nothing changed."
    else
      SecurityMailer.api_key_updated(@api_key.user, name: @api_key.name, changes: changes, **security_event_context).deliver_later
      audit "changed API key", @api_key, **changes.symbolize_keys
      redirect_to api_key_path(@api_key), notice: "API key updated."
    end
  end

  def destroy
    return redirect_to(api_keys_path, notice: "That API key was already revoked.") if @api_key.revoked?

    @api_key.event_context = event_context
    @api_key.revoke!
    SecurityMailer.api_key_revoked(@api_key.user, name: @api_key.name, **security_event_context).deliver_later
    audit "revoked API key", @api_key
    redirect_to api_keys_path, notice: "API key revoked."
  end

  private

  def set_api_key
    @api_key = Current.session.user.api_keys.find(params[:id])
  end

  # A revoked or expired key can't be brought back, so there is nothing to edit.
  def require_live_key
    redirect_to api_key_path(@api_key), alert: "Only an active API key can be edited." unless @api_key.active?
  end

  def api_key_params
    params.require(:api_key).permit(:name, :application_id, :expires_at, group_ids: [])
  end

  # The application a key opens is fixed when it is made; only its name and
  # groups can change.
  def api_key_update_params
    params.require(:api_key).permit(:name, group_ids: [])
  end

  def event_context
    {actor: Current.session.user, ip: request.remote_ip, user_agent: request.user_agent}
  end

  def forward_auth_apps_for_user
    user = Current.session.user
    Application.forward_auth.active.select { |app| app.user_allowed?(user) }
  end

  # A key carries only the groups chosen here, so a key for a worker can leave
  # out an admin group its owner is in.
  def user_groups
    Current.session.user.groups.order(:name)
  end
end
