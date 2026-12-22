# Notes what happened in the audit log. See AuditEvent.
module Auditing
  extend ActiveSupport::Concern

  MAX_USER_AGENT_LENGTH = 500

  private

  def audit(action, subject = nil, actor: Current.user, label: nil, **details)
    AuditEvent.record(
      action, subject: subject, actor: actor, label: label, details: details,
      ip: request.remote_ip,
      user_agent: request.user_agent&.dup&.force_encoding(Encoding::UTF_8)&.scrub&.first(MAX_USER_AGENT_LENGTH)
    )
  end

  # Nobody is named as having done it, since whoever it was didn't show that
  # they are the user.
  def audit_failed_sign_in(user, reason)
    audit "failed to sign in as", user, actor: nil, label: (AuditEvent::UNKNOWN_ACCOUNT unless user), reason: reason
  end
end
