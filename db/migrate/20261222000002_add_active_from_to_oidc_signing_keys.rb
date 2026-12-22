# When each signing key starts being used, so that the next one can be published
# before it is.
class AddActiveFromToOidcSigningKeys < ActiveRecord::Migration[8.1]
  def up
    add_column :oidc_signing_keys, :active_from, :datetime
    execute "UPDATE oidc_signing_keys SET active_from = created_at"
    change_column_null :oidc_signing_keys, :active_from, false
  end

  def down
    remove_column :oidc_signing_keys, :active_from
  end
end
