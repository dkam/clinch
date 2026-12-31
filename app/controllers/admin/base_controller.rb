module Admin
  class BaseController < ApplicationController
    before_action :require_admin
    # Everything but looking takes a recently confirmed password, so that a
    # copied session cookie can't make its holder an administrator for good. The
    # forms ask before they open, too, so that saving one rarely has to.
    require_recent_authentication unless: -> { (request.get? || request.head?) && %w[new edit].exclude?(action_name) }

    private

    def require_admin
      user = Current.session&.user
      unless user&.admin?
        redirect_to root_path, alert: "You must be an administrator to access this page."
      end
    end

    # The ids ticked in a form's list of checkboxes. When the form is shown again
    # with errors it's ticked from these, as they aren't on the record yet, and
    # saving it without them would leave them out.
    def chosen_ids(form, list)
      Array(params[form][list]).compact_blank.map(&:to_i)
    end

    # The set of user ids currently holding administrator access.
    def admin_user_ids
      User.joins(:groups).where(groups: {admin: true}).distinct.pluck(:id).to_set
    end

    # Both the user form and the group form can move someone into or out of the
    # administrator set, and flipping a group's own `admin` flag moves everyone
    # in it at once. So detection works on the resulting set of admin user ids
    # rather than on whichever field happened to be edited — a notification that
    # only fired on one of those screens would be bypassable from the other,
    # which is worse than not having it, since it invites trust it hasn't earned.
    #
    # Recipients are the affected user plus every other administrator. The actor
    # is left out; they just made the change.
    def notify_admin_access_delta(before_ids, fallback_group: nil)
      after_ids = admin_user_ids
      changed = (before_ids | after_ids) - (before_ids & after_ids)
      return if changed.empty?

      actor = Current.session.user
      context = security_event_context
      admin_emails = User.where(id: after_ids.to_a).pluck(:email_address)

      User.where(id: changed.to_a).find_each do |user|
        granted = after_ids.include?(user.id)
        group = granted ? user.groups.reload.find(&:admin?) : fallback_group
        recipients = ([user.email_address] + admin_emails).uniq - [actor.email_address]

        recipients.each do |recipient|
          SecurityMailer.admin_access_changed(
            user,
            recipient: recipient,
            granted: granted,
            group_name: group&.name || "an administrator group",
            actor_email: actor.email_address,
            **context
          ).deliver_later
        end
      end
    end

    # Notes an admin change in the audit log (AuditEvent), and as one greppable
    # line in the application log, saying who did what to which record from where.
    # details are kept in the audit log; the line only names them.
    def log_admin_action(action, record, details = {})
      event = audit(action, record, **details.symbolize_keys)

      Rails.logger.info(
        "Admin: #{event.actor_email} #{action} #{record.class.name}##{record.id} " \
        "(#{event.subject_label}) from #{event.ip_address} #{"(#{details.keys.join(", ")})" if details.any?}".squish
      )
    end

    # The same for saving a form, which may not have changed anything.
    def log_admin_update(action, record, before, also = {})
      details = saved_details(record).merge(membership_changes(before, memberships(record)), also)
      log_admin_action(action, record, details) if details.any?
    end

    # What saving the record changed, each as [from, to]. That a password was
    # set is worth knowing; its hash, or a client secret's, is not to be copied.
    def saved_details(record)
      changes = record.saved_changes.reject { |name, _| name.match?(/digest|secret|backup_codes|\A(id|created_at|updated_at)\z/) }
      changes["password"] = "changed" if record.saved_changes.key?("password_digest")
      changes
    end

    # Who and what a record is tied to, by name.
    def memberships(record)
      case record
      when User then {"groups" => record.groups.reload.map(&:name)}
      when Group then {"members" => record.users.reload.map(&:email_address), "applications" => record.applications.reload.map(&:name)}
      when Application then {"groups" => record.allowed_groups.reload.map(&:name)}
      end
    end

    def membership_changes(before, after)
      (before.keys | after.keys).to_h { |name|
        was, is = before.fetch(name, []), after.fetch(name, [])
        [name, {"added" => is - was, "removed" => was - is}.compact_blank]
      }.compact_blank
    end
  end
end
