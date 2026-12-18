# One entry in an API key's history: made, changed or revoked. Written once
# and never changed, so that the history can be trusted.
#
# details holds what the event needs to make sense later, by name rather than
# id, so it still reads after a group is renamed or deleted:
#   created  {"name", "application", "groups"}   groups is a list, or "all"
#   updated  {"name" => [from, to], "groups" => [from, to]}   only what changed
#   revoked  {"reason" => "account_deactivated"} or {}
# Events written for keys that existed before the history was kept also carry
# "backfilled" => true.
class ApiKeyEvent < ApplicationRecord
  ACTIONS = %w[created updated revoked].freeze

  belongs_to :api_key

  validates :action, inclusion: {in: ACTIONS}

  def readonly?
    persisted?
  end

  def backfilled?
    details["backfilled"] == true
  end

  # What happened, as sentences, for the key's page.
  def description
    case action
    when "created"
      lead = backfilled? ? "Existed before history was kept" : "Created"
      ["#{lead}, for #{details["application"]}, #{self.class.describe_groups(details["groups"])}."]
    when "updated"
      self.class.describe_changes(details)
    when "revoked"
      if details["reason"] == "account_deactivated"
        ["Revoked when the account was deactivated."]
      elsif backfilled?
        ["Revoked, before history was kept."]
      else
        ["Revoked."]
      end
    end
  end

  # The sentences for an update's changes, shared with the email that tells
  # the key's owner about them.
  def self.describe_changes(changes)
    lines = []
    if (name = changes["name"])
      lines << "Renamed from “#{name[0]}” to “#{name[1]}”."
    end
    if (groups = changes["groups"])
      from, to = groups
      if from == "all"
        lines << "Groups changed from all of the owner's groups to only: #{to.join(", ")}."
      else
        added = to - from
        removed = from - to
        lines << "Groups added: #{added.join(", ")}." if added.any?
        lines << "Groups removed: #{removed.join(", ")}." if removed.any?
      end
    end
    lines
  end

  def self.describe_groups(groups)
    if groups == "all"
      "carrying all of the owner's groups"
    else
      "carrying #{Array(groups).join(", ")}"
    end
  end
end
