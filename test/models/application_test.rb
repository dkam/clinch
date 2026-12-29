require "test_helper"

class ApplicationTest < ActiveSupport::TestCase
  test "sanitizes an SVG icon uploaded via UploadedFile (regression for FileNotFoundError)" do
    app = applications(:kavita_app)

    svg = %(<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><path d="M0 0"/></svg>)
    tempfile = Tempfile.new(["icon", ".svg"]).tap do |t|
      t.write(svg)
      t.rewind
    end
    uploaded = ActionDispatch::Http::UploadedFile.new(
      tempfile: tempfile,
      filename: "icon.svg",
      type: "image/svg+xml"
    )

    # Previously raised ActiveStorage::FileNotFoundError because the
    # before_validation callback called icon.download before the blob was
    # uploaded to disk.
    assert_nothing_raised do
      app.update!(icon: uploaded)
    end

    cleaned = app.icon.download
    refute_match(/<script/i, cleaned)
    assert_match(/<path/, cleaned)
  ensure
    tempfile&.close
    tempfile&.unlink
  end

  test "icon_dark is independently attachable and SVG-sanitized" do
    app = applications(:kavita_app)

    svg = %(<svg xmlns="http://www.w3.org/2000/svg"><script>boom()</script><circle cx="5" cy="5" r="3"/></svg>)
    tempfile = Tempfile.new(["dark", ".svg"]).tap do |t|
      t.write(svg)
      t.rewind
    end
    uploaded = ActionDispatch::Http::UploadedFile.new(
      tempfile: tempfile,
      filename: "dark.svg",
      type: "image/svg+xml"
    )

    assert_nothing_raised do
      app.update!(icon_dark: uploaded)
    end

    assert app.icon_dark.attached?
    cleaned = app.icon_dark.download
    refute_match(/<script/i, cleaned)
    assert_match(/<circle/, cleaned)
  ensure
    tempfile&.close
    tempfile&.unlink
  end

  test "rejects backchannel_logout_uri pointing at internal addresses (SSRF guard)" do
    app = applications(:kavita_app)

    internal_uris = [
      "http://127.0.0.1/logout",
      "http://localhost/logout",
      "https://169.254.169.254/latest/meta-data/",
      "http://10.0.0.5/logout",
      "http://192.168.1.10/logout"
    ]

    internal_uris.each do |uri|
      app.backchannel_logout_uri = uri
      refute app.valid?, "expected #{uri} to be rejected"
      assert_includes app.errors[:backchannel_logout_uri].join, "private, loopback, or link-local"
    end
  end

  test "allows backchannel_logout_uri pointing at a public host" do
    app = applications(:kavita_app)
    app.backchannel_logout_uri = "https://relying-party.example.com/backchannel-logout"

    assert app.valid?, app.errors.full_messages.to_sentence
  end

  # The form submits an empty field as "", not nil. An application with no
  # page of its own to open (a CLI, a file server) has nothing to put here.
  test "a blank landing_url is no landing URL" do
    app = applications(:kavita_app)

    ["", "   "].each do |blank|
      app.landing_url = blank
      assert app.valid?, "#{blank.inspect}: #{app.errors.full_messages.to_sentence}"
      assert_nil app.landing_url
    end
  end

  test "paths are saved as full addresses on the landing URL's host" do
    app = applications(:kavita_app)
    app.update!(
      landing_url: "https://Kavita.example.com:8443/library?tab=new",
      redirect_uris: "/signin-oidc?a=1\r\nhttps://auth.example.net/callback\r\n",
      backchannel_logout_uri: " /oidc/logout "
    )

    assert_equal ["https://kavita.example.com:8443/signin-oidc?a=1", "https://auth.example.net/callback"], app.reload.parsed_redirect_uris
    assert_equal "https://kavita.example.com:8443/oidc/logout", app.backchannel_logout_uri

    # What the application sends hasn't changed because its landing URL has.
    app.update!(landing_url: "https://elsewhere.example.com")
    assert_equal "https://kavita.example.com:8443/signin-oidc?a=1", app.reload.parsed_redirect_uris.first
    assert_equal "https://kavita.example.com:8443/oidc/logout", app.backchannel_logout_uri
  end

  test "a path is completed in a self-registered application's list too" do
    app = applications(:kavita_app)
    app.update!(landing_url: "https://kavita.example.com", redirect_uris: ["https://kavita.example.com/a", "/b"].to_json)

    assert_equal ["https://kavita.example.com/a", "https://kavita.example.com/b"], app.reload.parsed_redirect_uris
  end

  test "a path with no landing URL to complete it is refused" do
    app = applications(:kavita_app)
    app.assign_attributes(landing_url: "", redirect_uris: "/callback", backchannel_logout_uri: "/logout")

    assert_not app.valid?
    assert_match %r{must be full addresses.*: /callback\z}, app.errors[:redirect_uris].join
    assert app.errors[:backchannel_logout_uri].any?
  end

  test "a completed backchannel logout path is held to the same rules as a full one" do
    app = applications(:kavita_app)
    app.assign_attributes(landing_url: "http://192.168.1.10", backchannel_logout_uri: "/logout")

    assert_not app.valid?
    assert_includes app.errors[:backchannel_logout_uri].join, "private, loopback, or link-local"
  end

  test "a redirect URI that could never match is refused" do
    app = applications(:kavita_app)
    app.landing_url = "https://kavita.example.com"

    ["//other.example.com/callback", "kavita.example.com/callback", "kavita.example.com:8080/callback", "https://kavita example.com"].each do |uri|
      app.redirect_uris = uri
      assert_not app.valid?, uri
      assert_includes app.errors[:redirect_uris].join, uri
    end

    ["http://localhost:3000/callback", "http://[::1]:3000/callback", "com.example.app:/oauth2redirect", "myapp://callback"].each do |uri|
      app.redirect_uris = uri
      assert app.valid?, "#{uri}: #{app.errors.full_messages.to_sentence}"
    end
  end

  test "a redirect URI saved before they were checked doesn't stop other changes" do
    app = applications(:kavita_app)
    app.update_column(:redirect_uris, "kavita.example.com/callback")

    assert app.update(description: "Books"), app.errors.full_messages.to_sentence
  end

  test "one redirect URI in quotes is a list of one" do
    app = applications(:kavita_app)
    app.redirect_uris = '"https://kavita.example.com/signin-oidc"'

    assert_equal ["https://kavita.example.com/signin-oidc"], app.parsed_redirect_uris
  end

  test "a landing_url that is not a URL is still refused" do
    app = applications(:kavita_app)
    app.landing_url = "not a url"

    assert_not app.valid?
    assert_includes app.errors[:landing_url], "must be a valid URL"
  end

  test "destroying an application with a pending device code succeeds (regression for FK 500)" do
    app = applications(:kavita_app)
    device_code = app.oidc_device_codes.create!

    assert_difference("OidcDeviceCode.count", -1) do
      assert_nothing_raised { app.destroy }
    end
    refute OidcDeviceCode.exists?(device_code.id)
  end

  def forward_auth_app(pattern)
    Application.new(name: "FA", slug: "fa", app_type: "forward_auth", domain_pattern: pattern)
  end

  test "domain patterns treat everything but * literally" do
    assert forward_auth_app("app+test.example.com").matches_domain?("app+test.example.com")
    refute forward_auth_app("app+test.example.com").matches_domain?("appptest.example.com")
    refute forward_auth_app("foo|bar.example.com").matches_domain?("foo.evil.net")
    refute forward_auth_app("app?.example.com").matches_domain?("ap.example.com")
  end

  test "a malformed domain pattern does not raise when matching" do
    assert_nothing_raised do
      refute forward_auth_app("app[.example.com").matches_domain?("app.example.com")
    end
  end

  test "domain patterns match the whole host, ignoring case and port" do
    app = forward_auth_app("*.example.com")

    assert app.matches_domain?("App.Example.com:8443")
    refute app.matches_domain?("app.example.com.evil.net")
    refute app.matches_domain?("evil.net\napp.example.com")
    assert forward_auth_app("app-*.example.com").matches_domain?("app-staging.example.com")
  end

  test "rejects domain patterns that are not host names with * wildcards" do
    ["app[.example.com", "foo|bar.example.com", "(a|b).example.com", "app+.example.com",
      "app.example.com/path", "app.example.com:8443", "app..example.com", ".example.com"].each do |pattern|
      app = forward_auth_app(pattern)
      refute app.valid?, "expected #{pattern.inspect} to be rejected"
      assert app.errors[:domain_pattern].any?
    end
  end

  test "accepts host names, IP addresses and * wildcards as domain patterns" do
    ["app.example.com", "*.example.com", "*.*.example.com", "app-*.example.com",
      "api.*.com", "192.168.1.10", "media_server.lan", "localhost"].each do |pattern|
      app = forward_auth_app(pattern)
      app.valid?
      assert_empty app.errors[:domain_pattern], "expected #{pattern.inspect} to be accepted"
    end
  end

  test "a client may request the resources listed for it, however they are written, and no others" do
    app = Application.new(allowed_resources: "https://tuber.example.com/\r\nhttps://api.example.com/v1")

    assert app.may_request_resource?("https://tuber.example.com")
    assert app.may_request_resource?("https://Tuber.example.com:443")
    assert app.may_request_resource?("https://api.example.com/v1")

    assert_not app.may_request_resource?("http://tuber.example.com")
    assert_not app.may_request_resource?("https://tuber.example.com:8443")
    assert_not app.may_request_resource?("https://api.example.com")
    assert_not app.may_request_resource?("https://tuber.example.com.evil.example")
    assert_not Application.new.may_request_resource?("https://tuber.example.com")
  end

  test "allowed resources must be full addresses" do
    app = Application.new(allowed_resources: "tuber.example.com")
    app.validate
    assert app.errors[:allowed_resources].any?
  end
end
