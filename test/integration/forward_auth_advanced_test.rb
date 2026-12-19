require "test_helper"

# Advanced integration tests for Forward Auth API
class ForwardAuthAdvancedTest < ActionDispatch::IntegrationTest
  include ForwardAuthTokenCache

  setup do
    @user = users(:one)
    @admin_user = users(:two)
    @group = groups(:one)
    @group2 = groups(:two)
  end

  # End-to-End Authentication Flow Tests
  test "complete forward auth flow with default headers" do
    # Create an application with default headers
    grant_everyone_access Application.create!(name: "App", slug: "app-system-test", app_type: "forward_auth", domain_pattern: "app.example.com", active: true)

    # Step 1: Unauthenticated request to protected resource
    get "/api/verify", headers: {
      "X-Forwarded-Host" => "app.example.com",
      "X-Forwarded-Uri" => "/dashboard"
    }, params: {rd: "https://app.example.com/dashboard"}

    assert_response 302
    location = response.location
    assert_match %r{/signin}, location
    assert_match %r{rd=https%3A%2F%2Fapp\.example\.com%2Fdashboard}, location

    # Step 2: Extract return URL from session
    assert_equal "https://app.example.com/dashboard", session[:return_to_after_authenticating]

    # Step 3: Open the sign-in page, and sign in
    follow_to_signin(location)
    post "/signin", params: {email_address: @user.email_address, password: "password"}

    assert_response 303
    redirect_uri = URI.parse(response.location)
    assert_equal "https", redirect_uri.scheme
    assert_equal "app.example.com", redirect_uri.host
    assert_equal "/dashboard", redirect_uri.path

    # Step 4: The one-time token is exchanged for the app's cookie, and the
    # browser sent on to the dashboard without it
    get "/api/verify", headers: {"X-Forwarded-Host" => "app.example.com", "X-Forwarded-Uri" => redirect_uri.request_uri}
    assert_response 302
    assert_equal "https://app.example.com/dashboard", response.location

    # Step 5: Authenticated request to protected resource
    get "/api/verify", headers: {"X-Forwarded-Host" => "app.example.com"}

    assert_response 200
    assert_equal @user.email_address, response.headers["x-remote-user"]
    assert_equal @user.email_address, response.headers["x-remote-email"]
    assert_equal "false", response.headers["x-remote-admin"] unless @user.admin?
  end

  test "multiple domain access with single session" do
    # Create applications for different domains
    grant_everyone_access Application.create!(name: "App Domain", slug: "app-domain", app_type: "forward_auth", domain_pattern: "app.example.com", active: true)
    grant_everyone_access Application.create!(
      name: "Grafana", slug: "grafana-system-test", app_type: "forward_auth",
      domain_pattern: "grafana.example.com",
      active: true,
      headers_config: {user: "X-WEBAUTH-USER", email: "X-WEBAUTH-EMAIL"}
    )
    grant_everyone_access Application.create!(
      name: "Metube", slug: "metube-system-test", app_type: "forward_auth",
      domain_pattern: "metube.example.com",
      active: true,
      headers_config: {user: "", email: "", name: "", groups: "", admin: ""}
    )

    # Sign in once
    post "/signin", params: {email_address: @user.email_address, password: "password"}
    assert_response 303
    assert_redirected_to "/"

    # Test access to different applications, each with a cookie of its own
    # App with default headers
    pass_forward_auth("app.example.com")
    get "/api/verify", headers: {"X-Forwarded-Host" => "app.example.com"}
    assert_response 200
    assert response.headers.key?("x-remote-user")

    # Grafana with custom headers
    pass_forward_auth("grafana.example.com")
    get "/api/verify", headers: {"X-Forwarded-Host" => "grafana.example.com"}
    assert_response 200
    assert response.headers.key?("x-webauth-user")

    # Metube with no headers
    pass_forward_auth("metube.example.com")
    get "/api/verify", headers: {"X-Forwarded-Host" => "metube.example.com"}
    assert_response 200
    auth_headers = response.headers.select { |k, v| k.match?(/^x-remote-|^x-webauth-|^x-admin-/i) }
    assert_empty auth_headers
  end

  # Group-Based Access Control System Tests
  test "group-based access control with multiple groups" do
    # Create restricted application
    restricted_rule = Application.create!(
      name: "Admin", slug: "admin-system-test", app_type: "forward_auth",
      domain_pattern: "admin.example.com",
      active: true
    )
    restricted_rule.allowed_groups << @group
    restricted_rule.allowed_groups << @group2

    # Add user to first group only
    @user.groups << @group

    # Sign in
    post "/signin", params: {email_address: @user.email_address, password: "password"}
    assert_response 303

    # Should have access (in allowed group)
    pass_forward_auth("admin.example.com")
    get "/api/verify", headers: {"X-Forwarded-Host" => "admin.example.com"}
    assert_response 200
    assert_includes response.headers["x-remote-groups"], @group.name

    # Add user to second group
    @user.groups << @group2

    # Should show multiple groups
    get "/api/verify", headers: {"X-Forwarded-Host" => "admin.example.com"}
    assert_response 200
    groups_header = response.headers["x-remote-groups"]
    assert_includes groups_header, @group.name
    assert_includes groups_header, @group2.name

    # Remove user from all groups
    @user.groups.clear

    # Should be denied
    get "/api/verify", headers: {"X-Forwarded-Host" => "admin.example.com"}
    assert_response 403
  end

  test "default deny when no groups assigned to rule" do
    # An app with no allowed_groups now denies all users (was: bypass mode).
    Application.create!(
      name: "No Groups", slug: "nogroups-system-test", app_type: "forward_auth",
      domain_pattern: "nogroups.example.com",
      active: true
    )

    @user.groups.clear

    post "/signin", params: {email_address: @user.email_address, password: "password"}
    assert_response 303

    bounce_through_signin("nogroups.example.com")
    assert_response 403
  end

  # Security System Tests
  test "session expiration and cleanup" do
    # Create test application
    grant_everyone_access Application.create!(
      name: "Test", slug: "test-system-test", app_type: "forward_auth",
      domain_pattern: "test.example.com",
      active: true
    )

    # Sign in
    post "/signin", params: {email_address: @user.email_address, password: "password"}
    session_id = Session.last.id

    # Should work initially
    pass_forward_auth("test.example.com")
    get "/api/verify", headers: {"X-Forwarded-Host" => "test.example.com"}
    assert_response 200

    # Manually expire session
    session = Session.find(session_id)
    session.update!(expires_at: 1.hour.ago)

    # Should redirect to login
    get "/api/verify", headers: {"X-Forwarded-Host" => "test.example.com"}
    assert_response 302
    assert_equal "Session expired", response.headers["x-auth-reason"]

    # Session should be cleaned up
    assert_nil Session.find_by(id: session_id)
  end

  test "concurrent access with rate limiting considerations" do
    # Create wildcard application
    grant_everyone_access Application.create!(
      name: "Wildcard", slug: "wildcard-test", app_type: "forward_auth",
      domain_pattern: "*.example.com",
      active: true
    )

    # Sign in
    post "/signin", params: {email_address: @user.email_address, password: "password"}
    session = Session.last

    # Make multiple sequential requests (threads don't work in integration tests)
    results = []

    10.times do |i|
      # Each host's own cookie, as the browser would have it by now
      give_forward_auth_cookie(session, "app#{i}.example.com")
      start_time = Time.current

      get "/api/verify", headers: {
        "X-Forwarded-Host" => "app#{i}.example.com",
        "X-Forwarded-For" => "192.168.1.#{100 + i}"
      }

      end_time = Time.current

      results << {
        request_id: i,
        status: response.status,
        user: response.headers["x-remote-user"],
        duration: end_time - start_time
      }
    end

    # All requests should succeed
    results.each do |result|
      assert_equal 200, result[:status], "Request #{result[:request_id]} failed"
      assert_equal @user.email_address, result[:user], "Request #{result[:request_id]} has wrong user"
      assert result[:duration] < 1.0, "Request #{result[:request_id]} was too slow"
    end
  end

  # Complex Scenario System Tests
  test "complex multi-application scenario" do
    # Setup multiple applications with different requirements
    apps = [
      {
        domain: "dashboard.example.com",
        headers_config: {user: "X-DASHBOARD-USER", groups: "X-DASHBOARD-GROUPS"},
        groups: [@group]
      },
      {
        domain: "api.example.com",
        headers_config: {user: "X-API-USER", email: "X-API-EMAIL"},
        groups: []
      },
      {
        domain: "logs.example.com",
        headers_config: {user: "", email: "", name: "", groups: "", admin: ""},
        groups: []
      }
    ]

    # Create applications for each app
    apps.map.with_index do |app, idx|
      rule = Application.create!(
        name: "Multi App #{idx}", slug: "multi-app-#{idx}", app_type: "forward_auth",
        domain_pattern: app[:domain],
        active: true,
        headers_config: app[:headers_config]
      )
      if app[:groups].any?
        app[:groups].each { |group| rule.allowed_groups << group }
      else
        grant_everyone_access(rule)
      end
      rule
    end

    # Add user to required groups
    @user.groups << @group

    # Sign in once
    post "/signin", params: {email_address: @user.email_address, password: "password"}
    assert_response 303

    # Test access to each application
    apps.each do |app|
      pass_forward_auth(app[:domain])
      get "/api/verify", headers: {"X-Forwarded-Host" => app[:domain]}
      assert_response 200, "Failed for #{app[:domain]}"

      # Verify headers are correct
      if app[:headers_config][:user].present?
        assert response.headers.key?(app[:headers_config][:user]),
          "Missing header #{app[:headers_config][:user]} for #{app[:domain]}"
        assert_equal @user.email_address, response.headers[app[:headers_config][:user]],
          "Wrong user value in #{app[:headers_config][:user]} for #{app[:domain]}"
      else
        # Should have no auth headers
        auth_headers = response.headers.select { |k, v| k.match?(/^(x-remote-|x-webauth-|x-admin-)/i) }
        assert_empty auth_headers, "Should have no headers for #{app[:domain]}, got: #{auth_headers.keys.join(", ")}"
      end
    end
  end

  test "domain pattern edge cases" do
    # Test various domain patterns
    # Note: * matches one level only (no dots), so *.example.com matches app.example.com but not sub.app.example.com
    patterns = [
      {pattern: "*.example.com", domains: ["app.example.com", "api.example.com", "grafana.example.com"]},
      {pattern: "api.*.com", domains: ["api.example.com", "api.test.com"]},
      {pattern: "*.*.example.com", domains: ["app.dev.example.com", "api.staging.example.com"]}
    ]

    patterns.each_with_index do |pattern_config, idx|
      grant_everyone_access Application.create!(
        name: "Pattern Test #{idx}", slug: "pattern-test-#{idx}", app_type: "forward_auth",
        domain_pattern: pattern_config[:pattern],
        active: true
      )

      # Sign in
      post "/signin", params: {email_address: @user.email_address, password: "password"}

      # Test each domain
      pattern_config[:domains].each do |domain|
        pass_forward_auth(domain)
        get "/api/verify", headers: {"X-Forwarded-Host" => domain}
        assert_response 200, "Failed for pattern #{pattern_config[:pattern]} with domain #{domain}"
        assert_equal @user.email_address, response.headers["x-remote-user"]
      end

      # Clean up for next test
      delete "/session"
    end
  end

  # Performance System Tests
  test "system performance under load" do
    # Create test application with wildcard pattern
    grant_everyone_access Application.create!(name: "Load Test", slug: "loadtest", app_type: "forward_auth", domain_pattern: "*.loadtest.example.com", active: true)

    # Sign in
    post "/signin", params: {email_address: @user.email_address, password: "password"}
    session = Session.last

    # Performance test
    start_time = Time.current
    request_count = 50
    results = []

    request_count.times do |i|
      # Each host's own cookie, as the browser would have it by now
      give_forward_auth_cookie(session, "app#{i}.loadtest.example.com")
      request_start = Time.current

      get "/api/verify", headers: {
        "X-Forwarded-Host" => "app#{i}.loadtest.example.com"
      }

      request_end = Time.current

      results << {
        request_id: i,
        status: response.status,
        duration: request_end - request_start
      }
    end

    total_time = Time.current - start_time
    average_duration = results.map { |r| r[:duration] }.sum / request_count

    # Performance assertions
    assert total_time < 5.0, "Total time #{total_time}s is too slow"
    assert average_duration < 0.1, "Average request time #{average_duration}s is too slow"
    assert results.all? { |r| r[:status] == 200 }, "Some requests failed"

    # Calculate requests per second
    rps = request_count / total_time
    assert rps > 10, "Requests per second #{rps} is too low"
  end
end
