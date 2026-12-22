class ApplicationController < ActionController::Base
  include Authentication
  include RecentAuthentication
  include Auditing

  # Changes to the importmap will invalidate the etag for HTML responses
  stale_when_importmap_changes

  # CSRF protection
  protect_from_forgery with: :exception
  rescue_from ActionController::InvalidAuthenticityToken, with: :refuse_stale_token

  private

  # A page's security token goes out of date when the browser drops or replaces
  # its session: several tabs restored at once each start one, and only the last
  # is kept. A script gets a current token to try again with. That gives nothing
  # to another site, which can't read the answer.
  def refuse_stale_token(error)
    raise error unless json_request?

    render json: {error: "This page is out of date. Reload it and try again.", csrf_token: form_authenticity_token}, status: :unprocessable_entity
  end

  def security_event_context
    {ip: request.remote_ip, user_agent: request.user_agent, occurred_at: Time.current}
  end
end
