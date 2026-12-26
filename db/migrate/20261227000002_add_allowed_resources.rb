# The resources (RFC 8707) each OIDC client may ask for tokens for, and those
# each user has been asked about. A client could name any resource, without its
# user being told, and so get a token for an application it has nothing to do
# with.
#
# A client that has a live token for a resource goes on being allowed it, so
# that command-line tools keep working. Administrators should look these over.
class AddAllowedResources < ActiveRecord::Migration[8.1]
  def up
    add_column :applications, :allowed_resources, :text
    add_column :oidc_user_consents, :resources_granted, :text

    in_use = %w[oidc_access_tokens oidc_refresh_tokens].flat_map { |table|
      select_rows(<<~SQL)
        SELECT DISTINCT application_id, resource FROM #{table}
        WHERE resource IS NOT NULL AND resource != '' AND revoked_at IS NULL AND expires_at > CURRENT_TIMESTAMP
      SQL
    }.uniq

    in_use.group_by(&:first).each do |application_id, rows|
      resources = rows.map(&:last).sort.join("\n")
      execute "UPDATE applications SET allowed_resources = #{quote(resources)} WHERE id = #{application_id.to_i}"
    end
  end

  def down
    remove_column :oidc_user_consents, :resources_granted
    remove_column :applications, :allowed_resources
  end
end
