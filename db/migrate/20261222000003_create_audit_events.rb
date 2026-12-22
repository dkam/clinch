# Who did what: sign-ins, changes to accounts, and what administrators change.
# There are no foreign keys, because an event has to outlive the user or the
# application it is about.
class CreateAuditEvents < ActiveRecord::Migration[8.1]
  def change
    create_table :audit_events do |t|
      t.string :action, null: false
      t.integer :actor_id
      t.string :actor_email
      t.string :subject_type
      t.integer :subject_id
      t.string :subject_label
      t.json :details, null: false, default: {}
      t.string :ip_address
      t.string :user_agent
      t.datetime :created_at, null: false

      t.index :actor_id
      t.index [:subject_type, :subject_id]
      t.index :created_at
    end
  end
end
