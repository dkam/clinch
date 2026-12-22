# The claims a token's own authorization request asked for (OIDC Core §5.5).
# They used to be read from the user's consent, which the next authorization
# request rewrites, so a later request changed what tokens already issued
# returned. Null for tokens issued before this, which still read the consent.
class AddClaimsRequestsToOidcTokens < ActiveRecord::Migration[8.1]
  def change
    add_column :oidc_access_tokens, :claims_requests, :json
    add_column :oidc_refresh_tokens, :claims_requests, :json
  end
end
