class CreateApiKeyEvents < ActiveRecord::Migration[8.1]
  # A key's history: made, renamed, groups changed, revoked. A key can gain
  # groups after it has been handed out, so this is what says what it could
  # do at a given time. Events are written once and never changed.
  #
  # Keys that exist already get the events that can be read off their row: a
  # "created" at created_at and, if revoked, a "revoked" at revoked_at, both
  # marked backfilled, since who did it and from where weren't kept.
  class ApiKey < ActiveRecord::Base
    self.table_name = "api_keys"
  end

  class Event < ActiveRecord::Base
    self.table_name = "api_key_events"
  end

  def up
    create_table :api_key_events do |t|
      t.references :api_key, null: false, index: false, foreign_key: {on_delete: :cascade}
      t.string :action, null: false
      t.string :actor_email
      t.string :ip_address
      t.string :user_agent
      t.json :details, null: false, default: {}
      t.datetime :created_at, null: false
    end
    add_index :api_key_events, [:api_key_id, :created_at]

    ApiKey.find_each do |key|
      application = select_value("SELECT name FROM applications WHERE id = #{key.application_id.to_i}")
      groups = if key.all_groups
        "all"
      else
        select_values(<<~SQL).sort
          SELECT groups.name FROM groups
          JOIN api_key_groups ON api_key_groups.group_id = groups.id
          WHERE api_key_groups.api_key_id = #{key.id.to_i}
        SQL
      end

      Event.create!(api_key_id: key.id, action: "created", created_at: key.created_at,
        details: {"backfilled" => true, "name" => key.name, "application" => application, "groups" => groups})
      if key.revoked_at
        Event.create!(api_key_id: key.id, action: "revoked", created_at: key.revoked_at,
          details: {"backfilled" => true})
      end
    end
  end

  def down
    drop_table :api_key_events
  end
end
