module FormTestHelper
  # The values of the checkboxes or radio buttons of this name that are on
  def checked_values(name)
    css_select("input[name='#{name}'][checked]").map { |input| input["value"] }
  end

  def text_in(name)
    css_select("textarea[name='#{name}']").text.strip
  end
end

ActiveSupport.on_load(:action_dispatch_integration_test) do
  include FormTestHelper
end
