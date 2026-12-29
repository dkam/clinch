require "test_helper"
require "capybara/selenium/driver"

# Capybara 3.40.0 resets Chrome between tests by clearing storage for the
# origin "*", which Chrome 158 refuses ("* is not a valid URL"), so every
# system test errors in teardown. Capybara has fixed it (teamcapybara/capybara
# #2868) but not released the fix. Until it does, fall back the way that fix
# does: clear every cookie, and the local storage of the page being reset --
# the theme tests need a visitor's stored theme gone before the next test.
# Delete this once Capybara is past 3.40.0; the version check stops it applying.
module ClearStorageOnChrome158
  def reset!
    @origin_to_clear = origin_of_current_page if @browser
    super
  ensure
    @origin_to_clear = nil
  end

  private

  def execute_cdp(cmd, params = {})
    super
  rescue Selenium::WebDriver::Error::InvalidArgumentError
    raise unless cmd == "Storage.clearDataForOrigin" && params[:origin] == "*"

    super("Network.clearBrowserCookies")
    if @origin_to_clear && params[:storageTypes].include?("local_storage")
      super("Storage.clearDataForOrigin", origin: @origin_to_clear, storageTypes: "local_storage")
    end
  end

  def origin_of_current_page
    origin = Addressable::URI.parse(current_url)&.origin
    origin if origin&.start_with?("http")
  rescue Selenium::WebDriver::Error::WebDriverError
    nil
  end
end

if Capybara::VERSION == "3.40.0"
  Capybara::Selenium::Driver::ChromeDriver.prepend(ClearStorageOnChrome158)
end

class ApplicationSystemTestCase < ActionDispatch::SystemTestCase
  # Chrome warns about a password found in a data breach, as "password" has
  # been, a moment after it's used to sign in. The warning takes every click and
  # key until it's dismissed, and a test can't see it.
  driven_by :selenium, using: :headless_chrome, screen_size: [1400, 1400] do |options|
    options.add_preference("profile.password_manager_leak_detection", false)
  end
end
