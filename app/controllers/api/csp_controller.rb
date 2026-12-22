module Api
  class CspController < ApplicationController
    # CSP violation reports don't need authentication
    skip_before_action :verify_authenticity_token
    allow_unauthenticated_access

    # Each report reaches the logs and Sentry, so an unauthenticated flood would
    # fill both. A page with a real violation sends a handful per load.
    rate_limit to: 30, within: 1.minute, with: -> { head :too_many_requests }

    # A real report is a few hundred bytes; original-policy, the CSP itself,
    # is the longest field.
    MAX_REPORT_BYTES = 16.kilobytes
    MAX_FIELD_LENGTH = 2.kilobytes

    STRING_FIELDS = {
      blocked_uri: "blocked-uri",
      document_uri: "document-uri",
      referrer: "referrer",
      violated_directive: "violated-directive",
      effective_directive: "effective-directive",
      original_policy: "original-policy",
      disposition: "disposition",
      source_file: "source-file"
    }.freeze

    NUMBER_FIELDS = {
      line_number: "line-number",
      column_number: "column-number",
      status_code: "status-code"
    }.freeze

    # POST /api/csp-violation-report
    def violation_report
      return head :content_too_large if request.content_length.to_i > MAX_REPORT_BYTES

      body = request.body.read(MAX_REPORT_BYTES + 1).to_s
      return head :content_too_large if body.bytesize > MAX_REPORT_BYTES

      report_data = JSON.parse(body)
      csp_report = report_data["csp-report"] if report_data.is_a?(Hash)

      unless csp_report.is_a?(Hash) && csp_report.present?
        Rails.logger.warn "Received empty or invalid CSP violation report"
        return head :bad_request
      end

      # The subscribers (config/initializers/csp_*.rb) log the violation and
      # report it to Sentry.
      Rails.event.notify("csp.violation", {
        **STRING_FIELDS.transform_values { |key| clean(csp_report[key]) },
        **NUMBER_FIELDS.transform_values { |key| csp_report[key] if csp_report[key].is_a?(Integer) },
        user_agent: clean(request.user_agent),
        ip_address: request.remote_ip,
        current_user_id: Current.user&.id,
        timestamp: Time.current,
        session_id: Current.session&.id
      })

      head :no_content
    rescue JSON::ParserError
      Rails.logger.warn "Received a CSP violation report that is not JSON"
      head :bad_request
    end

    private

    # Report fields come from whoever sent the request and end up in log files
    # and Sentry. Only strings are kept, cut to length, with control characters
    # written out so that a newline can't start a forged log line. The page a
    # report is about may be one that an emailed link opened.
    def clean(value)
      return nil unless value.is_a?(String)

      Clinch::LinkTokens.filter(value[0, MAX_FIELD_LENGTH]).gsub(/[[:cntrl:]]/) { |char| format("\\x%02X", char.ord) }
    end
  end
end
