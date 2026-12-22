module Clinch
  # The links Clinch emails (password resets, invitations, email confirmations)
  # carry their token in the path. Until it is used, whoever has the token has
  # the account, and Rails filters query strings and forms out of its logs but
  # not paths. This does that, for everything that writes a URL down.
  module LinkTokens
    FILTERED = "[FILTERED]".freeze
    PATH = %r{(?<=/passwords/|/invitations/|/email_confirmations/)(?!new(?:[/?#]|\z))[^/?\#\s"]+}

    # Works through hashes and arrays, to take what Sentry collects as it is.
    def self.filter(value)
      case value
      # Anyone can send a path that isn't valid text, which gsub won't take
      when String then value.scrub.gsub(PATH, FILTERED)
      when Hash then value.transform_values { |nested| filter(nested) }
      when Array then value.map { |nested| filter(nested) }
      else value
      end
    end

    # An error or a transaction on its way to Sentry, which reads the request's
    # URL for itself.
    def self.filter_sentry_event(event)
      event.transaction = filter(event.transaction)
      event.contexts = filter(event.contexts)
      event.spans = filter(event.spans) if event.respond_to?(:spans)
      if event.request
        event.request.url = filter(event.request.url)
        event.request.headers = filter(event.request.headers)
      end
      event
    end

    # For the path in Rails' "Started GET" line
    module Request
      def filtered_path = LinkTokens.filter(super)
    end
  end
end
