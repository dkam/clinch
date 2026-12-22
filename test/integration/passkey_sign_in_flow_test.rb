require "test_helper"
require "webauthn/fake_client"

# The server's half of passkey sign-in: where it sends the browser, and what it
# says when the browser asks twice or asks late. test/system/passkey_sign_in_test.rb
# has the browser's half.
class PasskeySignInFlowTest < ActionDispatch::IntegrationTest
  include ForwardAuthTokenCache
  include ActionMailer::TestHelper

  setup do
    host! "auth.example.com"
    @user = User.create!(email_address: "passkey-flow@example.com", password: "password123")
    @authenticator = enroll_passkey(@user)
    @wiki = grant_everyone_access(Application.create!(name: "Wiki", slug: "wiki-flow", app_type: "forward_auth", domain_pattern: "wiki.example.com", active: true))
    grant_everyone_access(applications(:kavita_app))
  end

  test "signing in with a passkey goes back to the app the sign-in page was opened for" do
    get "/signin", params: {rd: "https://wiki.example.com/page", fa_state: SecureRandom.urlsafe_base64(32)}

    passkey_sign_in

    assert_match %r{\Ahttps://wiki\.example\.com/page\?fa_token=}, response.parsed_body["redirect_to"]
  end

  test "the app a sign-in page names wins over one abandoned earlier" do
    get authorize_url_for(state: "abandoned")
    get "/signin", params: {rd: "https://wiki.example.com/page", fa_state: SecureRandom.urlsafe_base64(32)}

    passkey_sign_in

    assert_match %r{\Ahttps://wiki\.example\.com/page}, response.parsed_body["redirect_to"]
  end

  test "with sign-in open for two apps, each page goes to its own" do
    first, second = 2.times.map { SecureRandom.urlsafe_base64(32) }
    get "/signin", params: {rd: "https://wiki.example.com/first", fa_state: first}
    get "/signin", params: {rd: "https://wiki.example.com/second", fa_state: second}

    passkey_sign_in(rd: "https://wiki.example.com/first", fa_state: first)

    location = response.parsed_body["redirect_to"]
    assert_match %r{\Ahttps://wiki\.example\.com/first\?fa_token=}, location
    token = Rack::Utils.parse_query(URI(location).query)["fa_token"]
    assert_equal first, Rails.cache.read("forward_auth_token:#{token}")[:state], "the token has to be tied to the state of the page that asked"
  end

  test "a repeated assertion doesn't tell a signed-in user their session expired" do
    challenge = passkey_challenge
    assertion = @authenticator.get(challenge: challenge, user_verified: true)
    2.times { post "/sessions/webauthn/verify", params: {credential: assertion}, as: :json }

    assert_response :success
    assert_equal true, response.parsed_body["success"]
    assert_equal 1, @user.sessions.count
  end

  test "asking to sign in again on a page left open just carries on" do
    passkey_sign_in

    assert_no_difference -> { @user.sessions.count } do
      post "/sessions/webauthn/challenge", params: {email: @user.email_address, rd: "https://wiki.example.com/page"}, as: :json
    end

    assert_response :success
    assert_equal true, response.parsed_body["signed_in"]
    assert_match %r{\Ahttps://wiki\.example\.com/page}, response.parsed_body["redirect_to"]
  end

  test "the sign-in page sends someone already signed in on their way" do
    passkey_sign_in

    get signin_path

    assert_redirected_to root_url
  end

  test "signing in again ends the session it replaces" do
    # Apps' cookies name the session. Left alive, the old one would keep them
    # signed in after signing out.
    passkey_sign_in
    old = @user.sessions.sole

    travel 10.minutes # any sooner and it's taken for a second click
    post signin_path, params: {email_address: @user.email_address, password: "password123"}

    assert_not Session.exists?(old.id)
    assert_equal 1, @user.sessions.count
  end

  test "remember me chosen with the password survives a passkey as the second step" do
    @user.enable_totp!
    post signin_path, params: {email_address: @user.email_address, password: "password123", remember_me: "1"}
    assert_redirected_to totp_verification_path

    passkey_sign_in

    assert @user.sessions.sole.remember_me
  end

  test "remember me left from an abandoned sign-in doesn't carry over" do
    @user.enable_totp!
    post signin_path, params: {email_address: @user.email_address, password: "password123", remember_me: "1"}

    travel SessionsController::PENDING_SIGN_IN_TTL + 1.minute do
      passkey_sign_in
      assert_not @user.sessions.sole.remember_me
    end
  end

  test "sign-in pages aren't kept by the browser" do
    get signin_path

    assert_match(/no-store/, response.headers["Cache-Control"])
  end

  test "an out-of-date security token is replaced, not blamed on the browser" do
    with_forgery_protection do
      post "/sessions/webauthn/challenge", params: {email: @user.email_address}, as: :json, headers: {"X-CSRF-Token" => "stale"}
      assert_response :unprocessable_entity
      token = response.parsed_body["csrf_token"]
      assert token.present?

      post "/sessions/webauthn/challenge", params: {email: @user.email_address}, as: :json, headers: {"X-CSRF-Token" => token}
      assert_response :success
    end
  end

  test "an out-of-date password form goes back to sign-in, keeping where it was going" do
    with_forgery_protection do
      post signin_path, params: {email_address: @user.email_address, password: "password123", rd: "https://wiki.example.com/page", authenticity_token: "stale"}

      assert_redirected_to signin_path(rd: "https://wiki.example.com/page")
      assert_equal 0, @user.sessions.count
    end
  end

  test "each step of signing in has a rate limit counter of its own" do
    # The store was picked when the class loaded, and is a null store in tests,
    # so look at which counters it is asked to add to.
    counters = []
    store = SessionsController.cache_store
    store.define_singleton_method(:increment) { |key, *, **| counters << key && nil }

    post signin_path, params: {email_address: "nobody@example.com", password: "wrong"}
    post totp_verification_path
    post "/sessions/webauthn/challenge"

    assert_equal 3, counters.grep(/\Arate-limit/).uniq.size, counters.inspect
  ensure
    store.singleton_class.remove_method(:increment)
  end

  test "a cloned passkey is refused and its owner told" do
    @user.webauthn_credentials.sole.update!(sign_count: 1000)

    assert_enqueued_email_with SecurityMailer, :suspicious_passkey_used, args: ->(args) { args.first == @user } do
      passkey_sign_in
    end

    assert_response :unprocessable_entity
    assert_equal 0, @user.sessions.count
    assert_equal 1000, @user.webauthn_credentials.sole.sign_count
  end

  test "registration tells the browser which passkeys the user already has" do
    post signin_path, params: {email_address: @user.email_address, password: "password123"}

    post "/webauthn/challenge", as: :json

    stored = Base64.urlsafe_decode64(@user.webauthn_credentials.sole.external_id)
    assert_equal [stored], response.parsed_body["excludeCredentials"].pluck("id")
  end

  test "a user who must use a passkey can't sign in with a password instead" do
    @user.update!(webauthn_required: true)

    post signin_path, params: {email_address: @user.email_address, password: "password123"}

    assert_redirected_to signin_path
    assert_equal 0, @user.sessions.count
  end

  test "a script whose session has ended hears so, and signing in returns to its page" do
    post "/webauthn/challenge", as: :json, headers: {"Referer" => "http://auth.example.com/profile"}

    assert_response :unauthorized
    assert_equal signin_path, response.parsed_body["signin_url"]

    passkey_sign_in
    assert_equal "/profile", URI(response.parsed_body["redirect_to"]).path
  end

  test "a form submitted after the session ended returns to its page, not its action" do
    delete "/webauthn/123", headers: {"Referer" => "http://auth.example.com/profile"}
    assert_redirected_to signin_path

    passkey_sign_in

    assert_equal "/profile", URI(response.parsed_body["redirect_to"]).path
  end

  private

  def enroll_passkey(user)
    authenticator = WebAuthn::FakeClient.new("http://localhost")
    challenge = WebAuthn.configuration.encoder.encode(SecureRandom.random_bytes(32))
    credential = WebAuthn::Credential.from_create(authenticator.create(challenge: challenge, user_verified: true))
    user.webauthn_credentials.create!(
      external_id: Base64.urlsafe_encode64(credential.id),
      public_key: Base64.urlsafe_encode64(credential.public_key),
      sign_count: credential.sign_count,
      nickname: "test key"
    )
    authenticator
  end

  def passkey_challenge(**params)
    post "/sessions/webauthn/challenge", params: {email: @user.email_address, **params}, as: :json
    assert_response :success
    response.parsed_body["challenge"]
  end

  def passkey_sign_in(**params)
    assertion = @authenticator.get(challenge: passkey_challenge(**params), user_verified: true)
    post "/sessions/webauthn/verify", params: {credential: assertion}, as: :json
  end

  def authorize_url_for(**params)
    app = applications(:kavita_app)
    "/oauth/authorize?#{{client_id: app.client_id, redirect_uri: app.parsed_redirect_uris.first, response_type: "code", scope: "openid", **params}.to_query}"
  end

  def with_forgery_protection
    original = ActionController::Base.allow_forgery_protection
    ActionController::Base.allow_forgery_protection = true
    yield
  ensure
    ActionController::Base.allow_forgery_protection = original
  end
end
