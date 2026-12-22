# Security Status

**Last Audit:** 2025-12-31. The September 2026 review,
[security-review-2026-09.md](security-review-2026-09.md), is more recent and
tracks its findings (CLN-01 to CLN-20) there.
**Target Users:** Self-hosters, small businesses

> **Beta Release Criteria:** See [beta-checklist.md](beta-checklist.md) for overall release readiness assessment.
>
> This document demonstrates our proactive approach to security through systematic vulnerability tracking and remediation.

---

## Summary

| Phase | Status | Description |
|-------|--------|-------------|
| Phase 1-2 | ✅ Complete | Rate limiting, security headers, tests |
| Phase 3 | ✅ Complete | Critical fixes (token DoS, plaintext storage, fail-open) |
| Phase 4 | ✅ Complete | High priority (PKCE, WebAuthn, email re-auth, TOTP encryption) |
| Phase 5 | 🟡 In Progress | Security enhancements |
| Phase 6 | ⏳ Optional | Hardening & documentation |

---

## Outstanding Security Issues

---

### ~~MEDIUM - Account Lockout Mechanism~~ / ~~Per-Account Rate Limiting~~

Done 2026-09-23 as CLN-03 in [security-review-2026-09.md](security-review-2026-09.md):
per-account failure limits on the password and TOTP steps (`SignInThrottle`),
and pending second-factor state that lapses after five minutes.

---

### ~~LOW - WebAuthn Clone Detection Action~~

Done 2026-12-22. A passkey whose signature counter doesn't advance is refused,
and its owner emailed. The code for this was there before, but the webauthn gem
raised on the counter first, so it never ran.

---

## Configuration Choices (Not Vulnerabilities)

These are policy decisions for self-hosters, not security bugs:

| Item | Default | Notes |
|------|---------|-------|
| Forward-auth cookie | One per app host | Set by `/api/verify` on each app's own host and bound to it, so an app can't replay its cookie at another (ADR 0009). The session cookie stays on Clinch's host (CLN-10). Adding a passkey, API key or authenticator, or changing anything in the admin area, needs a password entered in the last 15 minutes |
| Tokens in emailed links | Kept out of Clinch's logs | They are in the link's path, so a proxy in front of Clinch that logs requests (nginx does by default) writes them down. Until it is used or expires, a password reset link in that log opens the account: leave out `/passwords/`, `/invitations/` and `/email_confirmations/`, or keep the log private |
| Password change | Ends sessions and apps' sign-ins | Changed, reset by email or set by an admin. API keys keep working, because scripts depend on them; the email about the change says so |
| CSP policy | Nonce-based | No `unsafe-inline` or `unsafe-eval` |
| Logout redirect validation | Hinted client only | Must match one of the logging-out client's redirect URIs; query params ignored (CLN-06) |
| Invitation token lifetime | 24 hours | Add `INVITATION_TOKEN_LIFETIME` ENV for high-security deployments |
| Password minimum length | 8 chars | Add `PASSWORD_MIN_LENGTH` ENV, consider zxcvbn |
| Admin self-demotion | Refused | Admins can't disable themselves or remove their own admin access, so one always remains |

---

## Completed Fixes

### Phase 3 - Critical (December 2025)

**1. Token Lookup DoS** ✅
- Problem: O(n) BCrypt comparisons on token lookup
- Solution: HMAC-based token prefix for O(1) indexed lookup
- Files: `token_prefixable.rb`, token models, migration

**2. Plaintext Token Storage** ✅
- Problem: Access tokens stored in plaintext
- Solution: Removed `token` column, use BCrypt digest only
- Files: Migration, fixtures, tests

**3. Forward Auth Fail-Open** ✅
- Problem: Unmatched domains allowed by default
- Solution: Changed to fail-closed (403 for unconfigured domains)
- Files: `forward_auth_controller.rb`

---

### Phase 4 - High Priority (December 2025)

**4. PKCE Enforcement** ✅
- Problem: PKCE was optional
- Solution: Per-app PKCE with mandatory enforcement for public clients
- Files: Application model, OIDC controller, migration

**5. WebAuthn Info Disclosure** ✅
- Problem: `/webauthn/check` leaked user_id and preferred_method
- Solution: Minimal response, rate limiting (10/min), identical responses for non-existent users
- Files: `webauthn_controller.rb`

**6. OIDC State URL Encoding** ✅
- Problem: State parameter not consistently URL-encoded
- Solution: `CGI.escape()` on all redirect URLs
- Files: `oidc_controller.rb` (4 locations)

**7. Email Change Re-authentication** ✅
- Problem: Email could be changed without password
- Solution: Require current password for email changes
- Files: `profiles_controller.rb`, view

**12. TOTP Secret Encryption** ✅
- Problem: TOTP secrets stored in plaintext
- Solution: Rails `encrypts` with keys derived from SECRET_KEY_BASE
- Files: `user.rb`, `active_record_encryption.rb`

**13. WebAuthn Credential ID Enumeration** ✅
- Problem: Global credential lookup allowed enumeration via 404 vs 403 responses
- Solution: Scoped credential lookup to current user, identical responses
- Files: `webauthn_controller.rb`, `webauthn_credential_enumeration_test.rb`

---

## Security Strengths

- **Token security:** HMAC prefix + BCrypt, no plaintext storage
- **Authorization codes:** Pessimistic locking, single-use enforcement
- **Refresh tokens:** Family tracking for rotation attack detection
- **Reserved claims:** Validation prevents claim override attacks
- **Rate limiting:** Applied on all authentication endpoints
- **Forward auth:** Fail-closed by default
- **TOTP:** AES-256-GCM encryption at rest
- **Email changes:** Require password re-authentication
- **Credential isolation:** Scoped lookups prevent enumeration attacks

---

## Audit History

| Date | Event |
|------|-------|
| 2025-12-31 | Credential ID enumeration fix (scoped lookups) |
| 2025-12-31 | Security review - 1 new issue found (credential enumeration) |
| 2025-12-31 | Phase 4 completed (PKCE, WebAuthn, email re-auth, TOTP) |
| 2025-12-30 | Phase 3 completed (token DoS, plaintext storage, fail-open) |
| 2025-12-30 | Comprehensive security audit - 18 issues identified |
| Earlier | Phase 1-2 completed (rate limiting, headers, tests) |
