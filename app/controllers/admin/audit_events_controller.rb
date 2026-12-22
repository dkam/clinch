module Admin
  class AuditEventsController < BaseController
    def index
      @kind = params[:kind] if AuditEvent::KINDS.key?(params[:kind])
      @user = User.find_by(id: params[:user_id]) if params[:user_id].present?

      events = AuditEvent.newest_first
      events = events.of_kind(@kind) if @kind
      events = events.about(@user) if @user
      events = events.where(id: ...params[:before].to_i) if params[:before].present?

      # One more than fits, to know whether there are any older
      @events = events.limit(AuditEvent::PAGE + 1).to_a
      @older_than = @events[AuditEvent::PAGE - 1].id if @events.size > AuditEvent::PAGE
      @events = @events.first(AuditEvent::PAGE)
    end
  end
end
