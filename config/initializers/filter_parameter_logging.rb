# Be sure to restart your server when you modify this file.

# Configure parameters to be partially matched (e.g. passw matches password) and filtered from the log file.
# Use this to limit dissemination of sensitive information.
# See the ActiveSupport::ParameterFilter documentation for supported notations and behaviors.
Rails.application.config.filter_parameters += [
  :passw, :email, :secret, :token, :_key, :crypt, :salt, :certificate, :otp, :ssn, :cvv, :cvc, :backup,
  # :code partially matches the TOTP/backup `code` param, the OAuth authorization
  # `code`, and the PKCE `code_verifier`/`code_challenge` — all sensitive in logs.
  :code
]

# Tokens in the path of an emailed link: in the line that starts each request,
# and in the one for a redirect back to such a page.
require_relative "../../lib/clinch/link_tokens"
ActionDispatch::Request.prepend(Clinch::LinkTokens::Request)
Rails.application.config.filter_redirect << Clinch::LinkTokens::PATH
