# The RSA keys Clinch signs ID tokens, JWT access tokens and logout tokens with,
# when OIDC_PRIVATE_KEY (or the credentials file) doesn't supply one. The first
# process that needs a key generates it and keeps it here, so OIDC works with
# no setup and the key travels with the database's backups. It's encrypted
# with keys derived from SECRET_KEY_BASE, like TOTP secrets, so a copy of the
# database alone can't sign anything.
#
# There is one key until it is rotated. Then the next is published at once, is
# used after NOTICE, and the old one stays published for OVERLAP after that.
class OidcSigningKey < ApplicationRecord
  class RotationUnderway < StandardError; end

  # How long a new key is published before anything is signed with it. Apps keep
  # a copy of the key list, and not all of them fetch it again on meeting a key
  # they don't know.
  NOTICE = 24.hours

  # How long a key stays published once another has taken over: the longest an ID
  # or access token can live (see Application), and an hour for clocks that
  # disagree.
  OVERLAP = 25.hours

  encrypts :private_key_pem

  scope :in_order, -> { order(:active_from, :id) }

  class << self
    # The key to sign with.
    def current
      in_order.where(active_from: ..Time.current).last || generate
    end

    # The keys apps should know of: the current one, any still to come, and any
    # that signed something which may not have expired.
    def published
      keys = in_order.to_a
      keys.each_with_index.reject { |_, index|
        successor = keys[index + 1]
        successor && successor.active_from <= OVERLAP.ago
      }.map(&:first)
    end

    # Starts replacing the key as a matter of routine. Nothing stops working.
    def rotate!
      transaction do
        current
        if (coming = where(active_from: Time.current..).first)
          raise RotationUnderway, "A new key has already been made, and will be used from #{coming.active_from.to_fs(:long)} UTC."
        end

        record "rotated the signing key"
        add(active_from: NOTICE.from_now)
      end
    end

    # Replaces a key that someone else may have. Whatever it signed, whoever
    # signed it, stops being accepted as soon as apps fetch the key list again.
    def replace!
      transaction do
        delete_all
        record "replaced the signing key"
        add(active_from: Time.current)
      end
    end

    # A key that is no longer published is only something to lose.
    def prune
      where.not(id: published.map(&:id)).delete_all
    end

    private

    # On SQLite, Rails opens transactions with BEGIN IMMEDIATE, so a second
    # process generating at the same moment waits here, then finds the first
    # one's key instead of adding its own.
    def generate
      transaction { in_order.last || add(active_from: Time.current) }
    end

    # Only the rake tasks change keys, so there is no user to name.
    def record(action)
      AuditEvent.record(action, actor: "the server's console")
    end

    def add(active_from:)
      create!(private_key_pem: OpenSSL::PKey::RSA.new(2048).to_pem, active_from: active_from)
    end
  end
end
