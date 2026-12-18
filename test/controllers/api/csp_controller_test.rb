require "test_helper"

module Api
  class CspControllerTest < ActionDispatch::IntegrationTest
    REPORT_HEADERS = {"CONTENT_TYPE" => "application/csp-report"}.freeze

    def post_report(body)
      post "/api/csp-violation-report", params: body, headers: REPORT_HEADERS
    end

    def report(**fields)
      {"csp-report" => {
        "document-uri" => "https://clinch.example.com/signin",
        "violated-directive" => "script-src-elem",
        "blocked-uri" => "https://evil.example.com/x.js"
      }.merge(fields.transform_keys { |k| k.to_s.tr("_", "-") })}.to_json
    end

    def notified_payloads
      payloads = []
      subscriber = Object.new
      subscriber.define_singleton_method(:emit) { |event| payloads << event[:payload] }
      Rails.event.subscribe(subscriber) { |event| event[:name] == "csp.violation" }
      yield
      payloads
    ensure
      Rails.event.unsubscribe(subscriber)
    end

    test "accepts a CSP report" do
      payloads = notified_payloads { post_report(report) }

      assert_response :no_content
      assert_equal "script-src-elem", payloads.sole[:violated_directive]
    end

    test "rejects JSON that is not an object" do
      ["[]", "null", "123", %("text")].each do |body|
        post_report(body)
        assert_response :bad_request, "expected #{body} to be rejected"
      end
    end

    test "rejects a body that is not JSON" do
      post_report("not json")
      assert_response :bad_request
    end

    test "rejects an oversized report" do
      post_report(report(original_policy: "a" * Api::CspController::MAX_REPORT_BYTES))
      assert_response :content_too_large
    end

    test "escapes control characters so a report cannot forge log lines" do
      forged = "https://x.example.com/\nForwardAuth: User admin@example.com granted access"
      payloads = notified_payloads { post_report(report(blocked_uri: forged)) }

      blocked_uri = payloads.sole[:blocked_uri]
      refute_includes blocked_uri, "\n"
      assert_includes blocked_uri, "\\x0A"
    end

    test "passes on only strings and integers from the report" do
      payloads = notified_payloads do
        post_report(report(blocked_uri: {"nested" => "x"}, line_number: 12, column_number: "3"))
      end

      payload = payloads.sole
      assert_nil payload[:blocked_uri]
      assert_equal 12, payload[:line_number]
      assert_nil payload[:column_number]
    end
  end
end
