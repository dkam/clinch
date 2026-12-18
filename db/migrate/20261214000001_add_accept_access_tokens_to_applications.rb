class AddAcceptAccessTokensToApplications < ActiveRecord::Migration[8.1]
  # A forward-auth application that accepts OAuth access tokens at /api/verify,
  # as well as sessions and API keys. Off unless an admin turns it on, so no
  # existing application gains a new way in (ADR 0008).
  def change
    add_column :applications, :accept_access_tokens, :boolean, default: false, null: false
  end
end
