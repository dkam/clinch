# 0009 — Each host behind forward auth gets a cookie of its own

**Status:** Accepted · **Date:** 2026-12-18 · **Amended:** 2026-12-19 (point 7,
and the scheme and failed-attempt notes in points 2 and 6, after review)

## Context

Since CLN-10 the session cookie stays on Clinch's own host, and `/api/verify`
read a second, separately signed cookie, `clinch_forward_auth`, which sign-in
set on the parent domain (`Domain=.example.com`). The browser sends a
parent-domain cookie to every host under the domain, and the proxy passes it on
to every app's server. So anything that saw it could present it at every other
app behind forward auth, as that user and with the admin header if they had
it, for as long as the session lasted (up to 30 days). That includes a
compromised or malicious app, one that logs request headers, and a host on the
domain that Clinch doesn't protect at all. It also limited forward-auth apps to
Clinch's own parent domain.

## Decision

1. **No cookie on the parent domain.** Clinch no longer sets
   `clinch_forward_auth`, and `/api/verify` no longer accepts it. Clinch
   deletes the copies browsers still hold whenever they bring one to Clinch's
   host.
2. **`/api/verify` sets each host's cookie.** Sign-in, or a signed-in browser
   arriving at `/signin`, sends the browser back with the one-time `fa_token`,
   and only to a host that an active forward-auth app covers. `/api/verify`
   exchanges the token once the session, the user, the app and its groups
   have all been checked. It sets `clinch_app_session` with no `Domain` and
   redirects to the same URL without the token, over https in production
   whatever `X-Forwarded-Proto` says. Clinch's own pages get no token, but an
   app's do, whatever their path. The proxy returns a non-2xx
   response to the browser whole, `Set-Cookie` included. This was tested with
   Caddy 2.11 and Traefik 3.8.
3. **The cookie names its host.** Its signed value is the session's token and the
   host (lower case, without the port). `/api/verify` refuses it at any other
   host. An app that copies its cookie gains nothing it didn't have, because
   the cookie was already being sent to it.
4. **The cookie takes the `__Host-` prefix over HTTPS.** Browsers refuse a
   cookie of that name with a `Domain`, or set by any other host. So another
   app under the domain can't plant a cookie on this host, whether its own or
   one for an attacker's account.
5. **The token is read from `X-Forwarded-Uri` as well as a parameter.**
   Traefik, and Caddy configured with `uri /api/verify?rd=...`, pass the app's
   query string only in `X-Forwarded-Uri`. Earlier versions read only the
   parameter, so they never saw the token behind those proxies.
6. **The session has the last word.** The cookie expires with a remembered
   session, and otherwise when the browser closes. Signing out, or the session
   ending any other way, ends every app's cookie at once. `/api/verify`
   deletes a cookie whose session has ended when the browser presents it,
   without counting it toward the failed-attempt limit: Clinch signed it, so
   it wasn't guessed.
7. **The token is tied to the browser that was sent to sign in.** A token
   that any browser could redeem would let one user's token sign a different
   browser in to the app as that user. When `/api/verify` sends a browser to
   sign in, it sets a short-lived cookie on the app's host,
   `clinch_app_signin` (10 minutes, `__Host-` over HTTPS), and passes the same
   value to `/signin` as `fa_state`. Sign-in keeps it through every step and
   ties the token to it, and issues no token without one. The exchange needs
   the browser to present the matching cookie, and then deletes it.

## Consequences

- The first visit to each app in a session goes app → `/signin` → app with
  the token → app. A browser already signed in to Clinch sees only redirects.
  A link straight to `/signin?rd=<app URL>` gets no token, so the browser
  goes round through `/api/verify` once more to get one.
- Apps on a different domain from Clinch's now work.
- Browsers share a host's cookies across its ports, so two apps on one host
  share a cookie. The cookie is bound to the host, not the port.
- The proxy must send `X-Forwarded-Host` and `X-Forwarded-Uri`, and return
  non-2xx responses from `/api/verify` to the browser with their headers.
  Caddy's `forward_auth` and Traefik's `forwardAuth` do both by default.
  nginx's `auth_request` accepts only 2xx, 401 and 403 from the auth server,
  so it needs configuration of its own to pass the redirect and its cookie
  on. That configuration hasn't been tested.
- If `X-Forwarded-Uri` isn't a path, `/api/verify` lets the request through
  with the cookie on a 200, which Caddy doesn't pass to the browser. Each
  visit then goes round through `/signin` again.
- After the upgrade, each user's first visit to each app goes through one
  redirect. Browsers drop the old `clinch_forward_auth` within 30 days, after
  which the code that deletes it can go.

## Rejected

- **Keep the shared cookie and strip it at the proxy.** Caddy can remove one
  cookie from what it passes to the app; Traefik can't without a plugin. It
  also leaves hosts outside the proxy receiving the cookie.
- **A database row per host.** The signed value already binds the host and
  the session, and ending the session already ends the cookie. A row would
  add a table and a write per app per session, and give nothing the session
  list doesn't.
