# Cookies used to name a session by its row number. Restoring a backup rewinds
# the counter, so a session made afterwards could get a number that somebody
# else's browser still held a signed cookie for, and be opened by it. Cookies
# now carry a random token instead.
#
# Nothing presents the sessions there are now, since their cookies hold numbers,
# so they are deleted: everyone signs in to Clinch once after this upgrade.
class AddTokenToSessions < ActiveRecord::Migration[8.1]
  def up
    execute "DELETE FROM sessions"
    add_column :sessions, :token, :string, null: false
    add_index :sessions, :token, unique: true
  end

  def down
    remove_index :sessions, :token
    remove_column :sessions, :token
  end
end
