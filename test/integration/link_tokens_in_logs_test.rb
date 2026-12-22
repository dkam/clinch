require "test_helper"

# The links Clinch emails carry their token in the path, where Rails' parameter
# filter doesn't look. Until it is used the token is as good as the password, so
# it mustn't reach a log.
class LinkTokensInLogsTest < ActionDispatch::IntegrationTest
  setup { @user = User.create!(email_address: "links@example.com", password: "password123") }

  test "a password reset link's token stays out of the log" do
    token = @user.generate_token_for(:password_reset)

    log = logged do
      get edit_password_path(token)
      assert_response :success
      # Refused, so the redirect names the token again
      patch password_path(token), params: {password: "one-password", password_confirmation: "another"}
      assert_redirected_to edit_password_path(token)
    end

    assert_not_includes log, token
    assert_match %r{Started GET "/passwords/\[FILTERED\]/edit"}, log
  end

  test "an invitation's token stays out of the log" do
    @user.update!(status: :pending_invitation)
    token = @user.generate_token_for(:invitation_login)

    log = logged do
      get invitation_path(token)
      assert_response :success
      patch invitation_path(token), params: {password: "short", password_confirmation: "short"}
      assert_redirected_to invitation_path(token)
    end

    assert_not_includes log, token
  end

  test "an email confirmation's token stays out of the log" do
    @user.update!(unconfirmed_email: "links-new@example.com")
    token = @user.generate_token_for(:email_confirmation)

    assert_not_includes logged { get email_confirmation_path(token) }, token
  end

  test "a report from the browser about one of these pages leaves the token out" do
    page = "https://auth.example.com/passwords/THE-TOKEN/edit"
    events = []
    subscriber = Object.new.tap { |s| s.define_singleton_method(:emit) { |event| events << event } }
    Rails.event.subscribe(subscriber) { |event| event[:name] == "csp.violation" }

    post "/api/csp-violation-report", params: {"csp-report" => {
      "document-uri" => page, "referrer" => page, "violated-directive" => "img-src", "blocked-uri" => "https://elsewhere.example.com/a.png"
    }}.to_json, headers: {"Content-Type" => "application/csp-report"}

    assert_equal "https://auth.example.com/passwords/[FILTERED]/edit", events.sole[:payload][:document_uri]
    assert_not_includes events.to_s, "THE-TOKEN"
  ensure
    Rails.event.unsubscribe(subscriber)
  end

  test "other paths are logged as they are" do
    log = logged do
      get new_password_path
      get signin_path
    end

    assert_match 'Started GET "/passwords/new"', log
    assert_match 'Started GET "/signin"', log
  end

  test "what goes to Sentry leaves the token out, wherever it keeps the URL" do
    page = "https://auth.example.com/passwords/THE-TOKEN/edit"
    request = Struct.new(:url, :headers).new(page, {"Referer" => page})
    event = Struct.new(:transaction, :contexts, :spans, :request)
      .new("/passwords/THE-TOKEN/edit", {trace: {data: {"url" => page}}}, [{data: {path: "/invitations/THE-TOKEN"}}], request)

    Clinch::LinkTokens.filter_sentry_event(event)

    assert_not_includes event.to_h.to_s, "THE-TOKEN"
    assert_equal "/passwords/[FILTERED]/edit", event.transaction
  end

  test "a path that isn't valid text is still dealt with" do
    assert_equal "/passwords/[FILTERED]/edit", Clinch::LinkTokens.filter("/passwords/\xFF\xFE/edit")
  end

  private

  def logged
    io = StringIO.new
    logger = ActiveSupport::Logger.new(io, level: :info)
    Rails.logger.broadcast_to(logger)
    yield
    io.string
  ensure
    Rails.logger.stop_broadcasting_to(logger)
  end
end
