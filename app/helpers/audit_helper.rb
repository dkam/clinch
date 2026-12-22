module AuditHelper
  # An event's details, a line for each. See AuditEvent for their shapes.
  def audit_details(event)
    event.details.map do |name, value|
      next "With #{value}" if name == "with"

      described = case value
      when Hash then value.map { |change, items| "#{change} #{Array(items).join(", ")}" }.join("; ")
      when Array then value.map { |side| audit_value(side) }.join(" → ")
      else audit_value(value)
      end

      "#{name.humanize}: #{described}"
    end
  end

  private

  def audit_value(value)
    return "none" if value.nil? || value == "" || value == {} || value == []

    (value.is_a?(String) ? value : value.to_json).truncate(200)
  end
end
