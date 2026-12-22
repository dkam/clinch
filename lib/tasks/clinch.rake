namespace :clinch do
  desc "Reprint the first-run setup code, while no users exist"
  task setup_code: :environment do
    abort "Clinch already has a user; setup is closed." unless Setup.open?

    puts Setup.banner
  end

  namespace :signing_key do
    task check_stored: :environment do
      if OidcJwtService.key_configured?
        abort "Your signing key comes from OIDC_PRIVATE_KEY or the credentials file, so it has to be changed there. See docs/oidc-key-setup.md."
      end
    end

    desc "Replace the key OIDC tokens are signed with, as a routine: apps get a day's notice, and nothing stops working"
    task rotate: :check_stored do
      key = OidcSigningKey.rotate!
      puts "A new key has been made. Apps can see it now, and tokens are signed with it from #{key.active_from.to_fs(:long)} UTC."
    rescue OidcSigningKey::RotationUnderway => e
      abort e.message
    end

    desc "Replace a signing key that may have leaked: at once, and everything it signed stops being accepted"
    task replace: :check_stored do
      OidcSigningKey.replace!
      puts "Replaced. Tokens signed with the old key are refused as soon as each app fetches the key list again; restart any app that keeps it longer."
    end
  end
end
