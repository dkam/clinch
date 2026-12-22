require "test_helper"

# Rotating the signing key: apps have to be able to check what the old key
# signed until it has expired, and to learn of the new one before it is used.
class OidcSigningKeyRotationTest < ActionDispatch::IntegrationTest
  setup do
    @configured = ENV.to_h.slice("OIDC_PRIVATE_KEY", "OIDC_PREVIOUS_PRIVATE_KEY")
    @configured.each_key { |name| ENV.delete(name) }
    @user = users(:alice)
    @app = applications(:kavita_app)
  end

  teardown do
    %w[OIDC_PRIVATE_KEY OIDC_PREVIOUS_PRIVATE_KEY].each { |name| ENV[name] = @configured[name] }
  end

  test "a new key is published before anything is signed with it" do
    old = kid(id_token)

    OidcSigningKey.rotate!

    assert_equal 2, published_kids.size
    assert_equal old, kid(id_token), "apps that keep a copy of the key list don't have the new key yet"

    travel OidcSigningKey::NOTICE + 1.minute do
      assert_not_equal old, kid(id_token)
      assert_includes published_kids, kid(id_token)
    end
  end

  test "what the old key signed is good until it expires" do
    token = id_token
    OidcSigningKey.rotate!

    travel OidcSigningKey::NOTICE + 1.minute do
      assert_not_equal kid(token), kid(id_token)
      assert_equal @app.client_id, OidcJwtService.decode_id_token_hint(token)["aud"]
      assert_includes published_kids, kid(token)
    end
  end

  test "the old key is withdrawn once nothing it signed can still be valid" do
    old = kid(id_token)
    OidcSigningKey.rotate!

    travel OidcSigningKey::NOTICE + 24.hours do
      assert_includes published_kids, old, "a token signed at the last moment lives for up to a day"
    end

    travel OidcSigningKey::NOTICE + OidcSigningKey::OVERLAP + 1.minute do
      assert_equal [kid(id_token)], published_kids
      assert_not_includes published_kids, old

      OidcTokenCleanupJob.perform_now
      assert_equal 1, OidcSigningKey.count, "a key that is no longer used shouldn't be kept"
    end
  end

  test "a key that leaked is replaced at once, and what it signed is refused" do
    token = id_token
    access = OidcAccessToken.create!(application: @app, user: @user, scope: "openid")
    jwt = OidcJwtService.generate_access_token(access)
    assert OidcJwtService.decode_access_token(jwt)

    OidcSigningKey.replace!

    assert_equal [kid(id_token)], published_kids
    assert_not_equal kid(token), kid(id_token)
    assert_nil OidcJwtService.decode_id_token_hint(token)
    assert_nil OidcJwtService.decode_access_token(jwt)
  end

  test "rotating twice in a row doesn't use a key before it has been announced" do
    old = kid(id_token)
    OidcSigningKey.rotate!

    assert_raises(OidcSigningKey::RotationUnderway) { OidcSigningKey.rotate! }
    assert_equal old, kid(id_token)
    assert_equal 2, published_kids.size
  end

  test "with keys in the environment, the previous one is published but signs nothing" do
    previous = OpenSSL::PKey::RSA.new(2048)
    ENV["OIDC_PRIVATE_KEY"] = previous.to_pem
    token = id_token

    ENV["OIDC_PRIVATE_KEY"] = OpenSSL::PKey::RSA.new(2048).to_pem
    assert_nil OidcJwtService.decode_id_token_hint(token)

    ENV["OIDC_PREVIOUS_PRIVATE_KEY"] = previous.to_pem.gsub("\n", "\\n")
    assert_not_equal kid(token), kid(id_token)
    assert_equal [kid(id_token), kid(token)], published_kids
    assert OidcJwtService.decode_id_token_hint(token)

    # Only the public half is needed, so only that need be kept
    ENV["OIDC_PREVIOUS_PRIVATE_KEY"] = previous.public_key.to_pem
    assert OidcJwtService.decode_id_token_hint(token)
  end

  test "a token claiming a key Clinch doesn't have is refused" do
    forged = JWT.encode({iss: OidcJwtService.issuer_url, aud: @app.client_id, sub: "x"}, OpenSSL::PKey::RSA.new(2048), "RS256", {kid: kid(id_token)})
    assert_nil OidcJwtService.decode_id_token_hint(forged)

    unknown = JWT.encode({iss: OidcJwtService.issuer_url}, OpenSSL::PKey::RSA.new(2048), "RS256", {kid: "nobody"})
    assert_nil OidcJwtService.decode_id_token_hint(unknown)
  end

  private

  def id_token = OidcJwtService.generate_id_token(@user, @app)

  def kid(token) = JWT.decode(token, nil, false).last["kid"]

  def published_kids
    get "/.well-known/jwks.json"
    response.parsed_body["keys"].pluck("kid")
  end
end
