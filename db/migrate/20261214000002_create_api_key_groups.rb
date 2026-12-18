class CreateApiKeyGroups < ActiveRecord::Migration[8.1]
  # An API key carries the groups chosen when it was made, not every group its
  # owner is in, so a key an admin makes for a worker doesn't carry the admin
  # group. Keys that exist already keep the old meaning, all of the owner's
  # groups, through all_groups; keys made from now on name their groups.
  def change
    create_table :api_key_groups do |t|
      t.references :api_key, null: false, foreign_key: {on_delete: :cascade}
      t.references :group, null: false, foreign_key: {on_delete: :cascade}
      t.timestamps
    end
    add_index :api_key_groups, [:api_key_id, :group_id], unique: true

    # True for the rows that exist now, false for every key made after.
    add_column :api_keys, :all_groups, :boolean, default: true, null: false
    change_column_default :api_keys, :all_groups, from: true, to: false
  end
end
