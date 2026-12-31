class Application < ApplicationRecord
  has_secure_password :client_secret, validations: false

  # Virtual attribute to control client type during creation
  # When true, no client_secret will be generated (public client)
  attr_accessor :is_public_client

  # How this client's access tokens are formatted on the wire (ADR 0007).
  # "opaque" is a reference token the resource server introspects — instant
  # revocation, one callback per request. "jwt" is an RFC 9068 signed token the
  # resource server verifies offline against the JWKS — no callback at all, at
  # the cost of revocation not taking effect until the token expires. Choose jwt
  # for high-request-rate APIs that can tolerate a revocation lag of one
  # access_token_ttl; keep opaque (the default) everywhere else.
  ACCESS_TOKEN_FORMATS = %w[opaque jwt].freeze

  # A forward-auth domain pattern: dot-separated labels of host-name
  # characters, where * stands for any run of characters within one label.
  # Underscores are allowed for container and LAN names. See matches_domain?.
  DOMAIN_PATTERN_FORMAT = /\A[a-z0-9_*-]+(\.[a-z0-9_*-]+)*\z/

  # Virtual setters for TTL fields - accept human-friendly durations
  # e.g., "1h", "30m", "1d", or plain numbers "3600"
  def access_token_ttl=(value)
    parsed = DurationParser.parse(value)
    super(parsed)
  end

  def refresh_token_ttl=(value)
    parsed = DurationParser.parse(value)
    super(parsed)
  end

  def id_token_ttl=(value)
    parsed = DurationParser.parse(value)
    super(parsed)
  end

  after_commit :bust_forward_auth_cache, if: :forward_auth?

  has_one_attached :icon
  has_one_attached :icon_dark

  ICON_ATTACHMENTS = %i[icon icon_dark].freeze

  before_validation :sanitize_svg_icons
  after_save :fix_icon_content_types

  has_many :application_groups, dependent: :destroy
  # Destroys the join rows, not the groups, so removing a link runs
  # ApplicationGroup's after_commit and busts the forward-auth cache (see Group).
  has_many :allowed_groups, through: :application_groups, source: :group, dependent: :destroy
  has_many :application_user_claims, dependent: :destroy
  has_many :oidc_authorization_codes, dependent: :destroy
  has_many :oidc_device_codes, dependent: :destroy
  has_many :oidc_access_tokens, dependent: :destroy
  has_many :oidc_refresh_tokens, dependent: :destroy
  has_many :oidc_user_consents, dependent: :destroy
  has_many :oidc_pairwise_subjects, dependent: :delete_all
  has_many :api_keys, dependent: :destroy

  validates :name, presence: true
  validates :slug, presence: true, uniqueness: {case_sensitive: false},
    format: {with: /\A[a-z0-9-]+\z/, message: "only lowercase letters, numbers, and hyphens"}
  validates :app_type, presence: true,
    inclusion: {in: %w[oidc forward_auth]}
  validates :access_token_format, inclusion: {
    in: ACCESS_TOKEN_FORMATS,
    message: "%{value} is not a supported access token format"
  }
  validates :client_id, uniqueness: {allow_nil: true}
  validates :client_secret, presence: true, on: :create, if: -> { oidc? && confidential_client? }
  validates :domain_pattern, presence: true, uniqueness: {case_sensitive: false}, if: :forward_auth?
  validates :domain_pattern, format: {
    with: DOMAIN_PATTERN_FORMAT,
    message: "must be a host name such as app.example.com, with * for any part of a label (*.example.com)"
  }, if: -> { forward_auth? && domain_pattern.present? }
  validate :landing_url_is_a_web_address, if: -> { landing_url.present? }
  validates :backchannel_logout_uri, format: {
    with: URI::RFC2396_PARSER.make_regexp(%w[http https]),
    allow_nil: true,
    message: "must be a valid HTTP or HTTPS URL"
  }
  validate :backchannel_logout_uri_must_be_https_in_production, if: -> { backchannel_logout_uri.present? }
  validate :backchannel_logout_uri_not_internal, if: -> { backchannel_logout_uri.present? }

  # Only when they change, so one saved before this was checked doesn't stop
  # everything else about its application from being saved.
  validate :redirect_uris_are_full_addresses, if: -> { oidc? && will_save_change_to_redirect_uris? }
  validate :allowed_resources_are_absolute_uris, if: -> { allowed_resources.present? }

  # Icon validation using ActiveStorage validators
  validate :icon_validation

  # Token TTL validations (for OIDC apps)
  validates :access_token_ttl, numericality: {greater_than_or_equal_to: 300, less_than_or_equal_to: 86400}, if: :oidc?  # 5 min - 24 hours
  validates :refresh_token_ttl, numericality: {greater_than_or_equal_to: 300, less_than_or_equal_to: 7776000}, if: :oidc?  # 5 min - 90 days
  validates :id_token_ttl, numericality: {greater_than_or_equal_to: 300, less_than_or_equal_to: 86400}, if: :oidc?  # 5 min - 24 hours

  normalizes :slug, with: ->(slug) { slug.strip.downcase }
  normalizes :domain_pattern, with: ->(pattern) {
    normalized = pattern&.strip&.downcase
    normalized.blank? ? nil : normalized
  }
  normalizes :backchannel_logout_uri, with: ->(uri) {
    normalized = uri&.strip
    normalized.blank? ? nil : normalized
  }
  normalizes :landing_url, with: ->(url) {
    normalized = url&.strip
    normalized.blank? ? nil : normalized
  }

  before_validation :generate_client_credentials, on: :create, if: :oidc?
  before_validation :complete_paths_from_landing_url

  # Default header configuration for ForwardAuth
  DEFAULT_HEADERS = {
    user: "X-Remote-User",
    email: "X-Remote-Email",
    name: "X-Remote-Name",
    username: "X-Remote-Username",
    groups: "X-Remote-Groups",
    admin: "X-Remote-Admin"
  }.freeze

  # Scopes
  scope :active, -> { where(active: true) }
  scope :oidc, -> { where(app_type: "oidc") }
  scope :forward_auth, -> { where(app_type: "forward_auth") }
  scope :ordered, -> { order(domain_pattern: :asc) }

  # Type checks
  def oidc?
    app_type == "oidc"
  end

  def forward_auth?
    app_type == "forward_auth"
  end

  DCR_SETTING_KEY = "dynamic_client_registration".freeze

  # OAuth 2.0 Dynamic Client Registration (RFC 7591) is opt-in: it lets anyone
  # anonymously create an OIDC client, so it is disabled by default. An admin
  # toggles it at runtime (open the window, let a client self-register, attach it
  # to a group, close the window again). Newly registered clients are still
  # default-deny (no allowed_groups) until an admin grants access.
  #
  # The persisted Setting is authoritative once set; until then we fall back to
  # the CLINCH_DCR_ENABLED env var (bootstrap/headless default, off if unset).
  def self.dynamic_registration_enabled?
    stored = Setting.boolean(DCR_SETTING_KEY)
    return stored unless stored.nil?
    ActiveModel::Type::Boolean.new.cast(ENV["CLINCH_DCR_ENABLED"])
  end

  # RFC 8707 §2: a resource is an absolute URI with no fragment.
  def self.resource_uri?(value)
    uri = URI.parse(value)
    uri.absolute? && uri.fragment.nil?
  rescue URI::InvalidURIError
    false
  end

  def self_registered?
    parsed_metadata["dynamically_registered"] == true
  end

  # Whether an administrator stands behind this app. They do for one they made;
  # for one that registered itself, giving it a group is how they say so. Until
  # then its redirect URIs are only what a stranger typed, and Clinch must not
  # send browsers to them.
  def approved?
    !self_registered? || allowed_groups.any?
  end

  # Whether a new application is to be a public client. The form sends "false"
  # for one that isn't, so is_public_client itself won't do as the answer.
  def is_public_client_selected?
    ActiveModel::Type::Boolean.new.cast(is_public_client)
  end

  # Client type checks (for OIDC)
  def public_client?
    client_secret_digest.blank?
  end

  def confidential_client?
    !public_client?
  end

  # True when this client's access tokens are RFC 9068 JWTs rather than opaque
  # handles. See ACCESS_TOKEN_FORMATS for the trade-off.
  def jwt_access_tokens?
    access_token_format == "jwt"
  end

  # PKCE requirement check
  # Public clients MUST use PKCE (no client secret to protect auth code)
  # Confidential clients can optionally require PKCE (OAuth 2.1 recommendation)
  def requires_pkce?
    return false unless oidc?
    return true if public_client?  # Always require PKCE for public clients
    require_pkce?  # Check the flag for confidential clients
  end

  # Access control
  # Default-deny: an empty allowed_groups list means no one gets in.
  # To make an app accessible to "everyone", attach the seeded auto-assign
  # group (or any group every user is in).
  #
  # groups: the groups to judge by when they are fewer than the user's own,
  # as for an API key that carries only some of its owner's groups.
  def user_allowed?(user, groups: nil)
    return false unless active?
    return false unless user.active?
    ((groups || user.groups).to_a & allowed_groups.to_a).any?
  end

  # OIDC helpers
  def parsed_redirect_uris
    return [] unless redirect_uris.present?
    # One address in quotes is JSON as well, but not a list.
    Array.wrap(JSON.parse(redirect_uris)).map(&:to_s)
  rescue JSON::ParserError
    redirect_uris.split("\n").map(&:strip).reject(&:blank?)
  end

  # RFC 8707 resource identifier(s) this application serves as a resource server.
  # Used to authorize token introspection (see OidcController#caller_may_introspect?).
  def parsed_resource_identifiers
    return [] unless resource_identifiers.present?
    JSON.parse(resource_identifiers)
  rescue JSON::ParserError
    resource_identifiers.split("\n").map(&:strip).reject(&:blank?)
  end

  def serves_resource?(uri)
    parsed_resource_identifiers.include?(uri)
  end

  # The resources (RFC 8707) this client may ask for tokens for. Without a list
  # any client could name any resource, and get a token for its user that opens
  # an application it has nothing to do with.
  def parsed_allowed_resources
    allowed_resources.to_s.split
  end

  # A service that is also a client may ask for tokens for itself.
  def may_request_resource?(uri)
    (parsed_allowed_resources + parsed_resource_identifiers).any? { |allowed| same_resource?(allowed, uri) }
  end

  def parsed_metadata
    return {} unless metadata.present?
    JSON.parse(metadata)
  rescue JSON::ParserError
    {}
  end

  # ForwardAuth helpers
  def parsed_headers_config
    return {} unless headers_config.present?
    headers_config.is_a?(Hash) ? headers_config : JSON.parse(headers_config)
  rescue JSON::ParserError
    {}
  end

  # Check if a domain matches this application's pattern (for ForwardAuth)
  #
  # The pattern is a host name in which * stands for any run of characters
  # within one label. Everything else is literal: escaping the whole pattern
  # keeps a stray +, |, ( or [ from widening the rule (which also widens the
  # post-login redirect allow-list) or raising RegexpError on every check.
  def matches_domain?(domain)
    return false if domain.blank? || !forward_auth? || domain_pattern.blank?

    pattern = Regexp.escape(domain_pattern).gsub("\\*", "[^.]*")

    # A forwarded host can carry a port (app.example.com:8443); patterns don't.
    /\A#{pattern}\z/i.match?(domain.downcase.sub(/:\d+\z/, ""))
  end

  # Policy determination based on user status (for ForwardAuth)
  def policy_for_user(user)
    return "deny" unless active?
    return "deny" unless user.active?

    if user_allowed?(user)
      # Require 2FA if user has TOTP configured, otherwise one factor
      user.totp_enabled? ? "two_factor" : "one_factor"
    else
      "deny"
    end
  end

  # Get effective header configuration (for ForwardAuth)
  def effective_headers
    DEFAULT_HEADERS.merge(parsed_headers_config.symbolize_keys)
  end

  # The OAuth scope an access token needs for each header to be sent, the
  # same scope that releases the matching claim at userinfo and introspection.
  # admin goes with groups because it is read off the user's groups.
  HEADER_SCOPES = {
    user: "email",
    email: "email",
    name: "profile",
    username: "profile",
    groups: "groups",
    admin: "groups"
  }.freeze

  # Generate headers for a specific user (for ForwardAuth)
  #
  # groups: the groups to report when they are fewer than the user's own, as
  # for an API key that carries only some of them. Admin is judged by these
  # too, so a key without an admin group doesn't say "true".
  #
  # scopes: for an OAuth access token, the scopes it was granted. A header is
  # sent only if its HEADER_SCOPES scope is among them. nil, for a session or
  # an API key, sends every configured header.
  def headers_for_user(user, groups: nil, scopes: nil)
    headers = {}
    effective = effective_headers
    groups = (groups || user.groups).to_a

    # Only generate headers that are configured (not set to nil/false)
    effective.each do |key, header_name|
      next unless header_name.present?  # Skip disabled headers
      next if scopes && !scopes.include?(HEADER_SCOPES[key])

      case key
      when :user, :email
        headers[header_name] = user.email_address
      when :name
        headers[header_name] = user.name.presence || user.email_address
      when :username
        headers[header_name] = user.username if user.username.present?
      when :groups
        headers[header_name] = groups.map(&:name).join(",") if groups.any?
      when :admin
        headers[header_name] = groups.any?(&:admin?) ? "true" : "false"
      end
    end

    headers
  end

  # Check if all headers are disabled (for ForwardAuth)
  def headers_disabled?
    headers_config.present? && effective_headers.values.all?(&:blank?)
  end

  # Generate and return a new client secret
  def generate_new_client_secret!
    secret = SecureRandom.urlsafe_base64(48)
    self.client_secret = secret
    save!
    secret
  end

  # Token TTL helper methods (for OIDC)
  def access_token_expiry
    (access_token_ttl || 3600).seconds.from_now
  end

  def refresh_token_expiry
    (refresh_token_ttl || 2592000).seconds.from_now
  end

  def id_token_expiry_seconds
    id_token_ttl || 3600
  end

  # Human-readable TTL for display
  def access_token_ttl_human
    duration_to_human(access_token_ttl || 3600)
  end

  def refresh_token_ttl_human
    duration_to_human(refresh_token_ttl || 2592000)
  end

  def id_token_ttl_human
    duration_to_human(id_token_ttl || 3600)
  end

  # Get app-specific custom claims for a user
  def custom_claims_for_user(user)
    app_claim = application_user_claims.find_by(user: user)
    app_claim&.parsed_custom_claims || {}
  end

  # Check if this application supports backchannel logout
  def supports_backchannel_logout?
    backchannel_logout_uri.present?
  end

  # Check if a user has an active session with this application
  # (i.e., has valid, non-revoked tokens)
  def user_has_active_session?(user)
    oidc_access_tokens.where(user: user).valid.exists? ||
      oidc_refresh_tokens.where(user: user).valid.exists?
  end

  private

  # https://App.example.com:443/ and https://app.example.com are one resource
  def same_resource?(one, other)
    one == other || normalized_resource(one) == normalized_resource(other)
  rescue URI::Error
    false
  end

  def normalized_resource(uri)
    uri = URI.parse(uri).normalize
    uri.port = nil if uri.port == uri.default_port
    uri.to_s.chomp("/")
  end

  # Most applications are signed in to and out of on the host people open them
  # at, so an administrator can type only the path. It's the full address that
  # is kept: a redirect URI has to be exactly what the application sends, and
  # neither should move when the landing URL does.
  def complete_paths_from_landing_url
    origin = landing_url_origin
    return unless origin

    complete = ->(uri) { path_only?(uri) ? "#{origin}#{uri}" : uri }

    self.backchannel_logout_uri = complete.call(backchannel_logout_uri)
    if parsed_redirect_uris.any? { |uri| path_only?(uri) }
      self.redirect_uris = parsed_redirect_uris.map(&complete).join("\n")
    end
  end

  # Normalized, as applications send their host name in lower case.
  def landing_url_origin
    uri = URI.parse(landing_url.to_s).normalize
    uri.origin if uri.is_a?(URI::HTTP) && uri.host.present?
  rescue URI::InvalidURIError
    nil
  end

  # "//example.com/callback" is another host, not a path.
  def path_only?(uri)
    uri.to_s.match?(%r{\A/(?!/)})
  end

  # Anything less never matches what an application sends, and nothing would say
  # so until someone tried to sign in.
  def redirect_uris_are_full_addresses
    bad = parsed_redirect_uris.reject { |uri| full_address?(uri) }
    return if bad.empty?

    errors.add(:redirect_uris, "must be full addresses, or paths with a landing URL to complete them: #{bad.join(", ")}")
  end

  # Any scheme will do, as phone and desktop apps have their own. But
  # "app.example.com:8080/callback" parses as an address whose scheme is the
  # host, so digits after the first colon mean the scheme was left out.
  def full_address?(uri)
    URI.parse(uri).absolute? && !uri.match?(%r{\A[^/:]+:\d})
  rescue URI::InvalidURIError
    false
  end

  def allowed_resources_are_absolute_uris
    bad = parsed_allowed_resources.reject { |uri| self.class.resource_uri?(uri) }
    errors.add(:allowed_resources, "must be full addresses without a #fragment: #{bad.join(", ")}") if bad.any?
  end

  def bust_forward_auth_cache
    Rails.application.config.forward_auth_cache&.delete("fa_apps")
  end

  def fix_icon_content_types
    ICON_ATTACHMENTS.each do |attr|
      attachment = public_send(attr)
      next unless attachment.attached?
      # Fix SVG content type if it was detected incorrectly
      if attachment.filename.extension == "svg" && attachment.content_type == "application/octet-stream"
        attachment.blob.update(content_type: "image/svg+xml")
      end
    end
  end

  def sanitize_svg_icons
    # Runs in before_validation. The blob has NOT yet been uploaded to disk at
    # this point (Active Storage uploads in before_save), so we cannot call
    # download — we must read from the pending attachable.
    #
    # attach below re-sets attachment_changes and would re-fire this callback;
    # we skip if the pending attachable is the cleaned hash we just installed
    # (tracked by object identity, per-attribute).
    @svg_sanitized_attachables ||= {}

    ICON_ATTACHMENTS.each do |attr|
      change = attachment_changes[attr.to_s]
      next unless change
      attachable = change.attachable
      next if attachable.equal?(@svg_sanitized_attachables[attr])

      raw_svg, filename, content_type = read_pending_icon(attachable)
      next unless raw_svg
      next unless content_type == "image/svg+xml" || filename.to_s.downcase.end_with?(".svg")

      doc = Loofah.xml_document(raw_svg)
      doc.scrub!(SvgScrubber.new)
      clean_svg = doc.to_xml

      sanitized = {
        io: StringIO.new(clean_svg),
        filename: filename,
        content_type: "image/svg+xml"
      }
      @svg_sanitized_attachables[attr] = sanitized
      public_send(attr).attach(sanitized)
    end
  end

  def read_pending_icon(attachable)
    case attachable
    when ActionDispatch::Http::UploadedFile, Rack::Test::UploadedFile
      content = attachable.read
      attachable.rewind
      [content, attachable.original_filename, attachable.content_type]
    when Hash
      io = attachable[:io] || attachable["io"]
      return [nil, nil, nil] unless io
      content = io.read
      io.rewind if io.respond_to?(:rewind)
      [content,
        attachable[:filename] || attachable["filename"],
        attachable[:content_type] || attachable["content_type"]]
    else
      [nil, nil, nil]
    end
  end

  def icon_validation
    allowed_types = ["image/png", "image/jpg", "image/jpeg", "image/gif", "image/svg+xml"]

    ICON_ATTACHMENTS.each do |attr|
      attachment = public_send(attr)
      next unless attachment.attached?

      unless allowed_types.include?(attachment.content_type)
        errors.add(attr, "must be a PNG, JPG, GIF, or SVG image")
      end

      if attachment.blob.byte_size > 2.megabytes
        errors.add(attr, "must be less than 2MB")
      end
    end
  end

  def duration_to_human(seconds)
    if seconds < 3600
      "#{seconds / 60} minutes"
    elsif seconds < 86400
      "#{seconds / 3600} hours"
    else
      "#{seconds / 86400} days"
    end
  end

  def generate_client_credentials
    self.client_id ||= SecureRandom.urlsafe_base64(32)
    # Generate client secret only for confidential clients
    # Public clients (is_public_client checked) don't get a secret - they use PKCE only
    if new_record? && client_secret.blank? && !is_public_client_selected?
      secret = SecureRandom.urlsafe_base64(48)
      self.client_secret = secret
    end
  end

  # The dashboard links here. Parsed, not matched for an http URL somewhere in
  # it, which "javascript:...//http://x" also has.
  def landing_url_is_a_web_address
    uri = URI.parse(landing_url)
    errors.add(:landing_url, "must be a valid URL") unless uri.is_a?(URI::HTTP) && uri.host.present?
  rescue URI::InvalidURIError
    errors.add(:landing_url, "must be a valid URL")
  end

  def backchannel_logout_uri_must_be_https_in_production
    return unless Rails.env.production?
    return unless backchannel_logout_uri.present?

    begin
      uri = URI.parse(backchannel_logout_uri)
      unless uri.scheme == "https"
        errors.add(:backchannel_logout_uri, "must use HTTPS in production")
      end
    rescue URI::InvalidURIError
      # Let the format validator handle invalid URIs
    end
  end

  # SSRF guard: the backchannel logout URI is dialled server-side on every user
  # logout, so it must not target internal infrastructure (loopback, private
  # ranges, or the link-local cloud metadata endpoint). This is the fast,
  # config-time check; BackchannelLogoutJob re-checks with DNS resolution.
  def backchannel_logout_uri_not_internal
    uri = URI.parse(backchannel_logout_uri)
    if uri.host.present? && PrivateAddressCheck.internal_host?(uri.host)
      errors.add(:backchannel_logout_uri, "must not point to a private, loopback, or link-local address")
    end
  rescue URI::InvalidURIError
    # Let the format validator handle invalid URIs
  end
end
