# 0008 — Forward auth accepts access tokens bound to the host; non-browsers get a 401

**Status:** Accepted · **Date:** 2026-12-14

## Decision

`/api/verify` accepts an OAuth access token as a bearer credential, beside
sessions and `clk_` API keys, under five rules:

1. **Opt-in per application.** A forward-auth `Application` accepts access tokens
   only when `accept_access_tokens` is on. It is off by default, so no existing
   application gains a new way in.
2. **The token must name the host.** Its RFC 8707 `resource` must be the origin
   of the host being reached: `https://tuber.example.com` for
   `tuber.example.com`, `http://tuber.internal:8080` for `tuber.internal:8080`.
   A token with no resource, a different host, a different port, or a path is
   refused. Nothing else on an access token ties it to a forward-auth
   application, so without this one token would pass every application its user
   can reach.
3. **The host's application decides access.** The application that governs the
   forwarded host (the most specific match, as for API keys) must be active,
   must accept tokens, and must allow the user. The OIDC client the token was
   issued to is not a forward-auth application and has no say beyond rule 4.
4. **The token is judged as introspection judges it.** It must be live, its
   client and user active, the user still allowed on the client, and the
   consent behind it not withdrawn.
5. **Scopes decide the headers.** `email` sends user and email, `profile` sends
   name and username, `groups` sends groups and admin. A token with `openid`
   alone authenticates and says nothing about its user.

Separately, a request with no usable session that **does not accept
`text/html`** gets a `401` with a `WWW-Authenticate: Bearer` challenge instead
of a `302` to `/signin`. When the host's application accepts tokens, the
challenge carries `resource_metadata` (RFC 9728 §5.1), and clinch serves that
metadata at `/.well-known/oauth-protected-resource` for the application's
origin.

And `clk_` API keys now carry the groups chosen for them rather than every group
their owner is in. Those groups, and the key's name, can be edited later, and
each key keeps a history of how it was made, changed and revoked.

## Context

Tuber (a work queue) is moving from the beanstalkd protocol to HTTP behind
Caddy with forward auth. Workers use `clk_` keys; people at a terminal should
log in with the device flow ([0002](0002-device-authorization-grant.md)) and
reach tuber with the resulting token. `/api/verify` only knew `clk_` keys, so
that token got a 401. A CLI with no token got a 302 to an HTML sign-in page,
which it can do nothing with.

## Why opt-in

When this was decided, resource indicators were pass-through: any OIDC client a
user had approved could ask for a token for any resource, without the user
seeing that resource. Each client now has a list of the resources it may name,
and the user is told ([0004](0004-resource-indicators.md)), but a second check,
on the application's side, is still worth having. If every forward-auth application accepted
tokens, a client compromised or written carelessly could reach all of them as
that user. Opt-in confines that to the applications an admin chose, the ones
built to be reached from a terminal.

## Why the resource must be an origin

Forward-auth rules are per host. A resource with a path names something
narrower than a host, typically an API that introspects its own tokens. Taking
it as a pass for the whole host would let a token minted for
`https://shared.example.com/api` open everything behind forward auth on that
host.

## Why judge by `Accept`

A browser navigating asks for `text/html` and can follow a redirect to sign in.
Anything else (a CLI, a script, `fetch()` from a page) only receives the sign-in
page as an error. Caddy, Traefik and nginx all pass the client's `Accept` to
the auth request. A 401 also suits `fetch()` from a page behind forward auth
better than the cross-origin redirect it got before, which it couldn't follow.

## Consequences

- **The proxy must route the metadata path to clinch, past forward auth**, on
  the application's own origin, or discovery loops on 401s:

  ```caddyfile
  tuber.example.com {
      handle /.well-known/oauth-protected-resource {
          reverse_proxy clinch:3000
      }
      handle {
          forward_auth clinch:3000 {
              uri /api/verify
              copy_headers Remote-User Remote-Groups
          }
          reverse_proxy 127.0.0.1:11301
      }
  }
  ```

  The document is built from `X-Forwarded-Host` and `X-Forwarded-Proto`, so it
  names the origin the client used. In production that host must also pass
  clinch's host check (`config.hosts`), as it already must for `/api/verify`.
- **Revocation is immediate for both token formats.** `/api/verify` looks up the
  token's row on every request, JWT or opaque, so revoking a token, a consent,
  a client or a user takes effect on the next connection.
- **A CLI must request the scopes it needs.** Without `groups`, the application
  sees no groups; without `email`, no user.
- **Status codes differ by credential.** A token whose user the application
  doesn't allow gets a 403; an API key in the same position still gets a 401,
  as it did before, to keep existing clients unchanged.
- **API keys:** keys made before this change keep carrying all of their owner's
  groups (`all_groups`) until they are edited. New keys carry only the groups
  ticked, less any their owner later leaves, and admin status is judged by
  those groups. A key an admin makes for a worker no longer carries the admin
  group unless ticked.
- **Editing keys, and their history.** Replacing a deployed key means
  redeploying everything that holds it, so a key's name and groups can be
  edited in place. Editing can give an existing credential more power, so it
  needs a recently confirmed password, as making a key does, and every change
  is emailed to the owner and kept in `api_key_events`: who, when, from where,
  and the groups before and after, by name. This is clinch's first history
  table; admin actions are still recorded only as log lines
  (`Admin::BaseController`). A key's history begins with this change: keys
  that already existed get a "created" event, and "revoked" if they were,
  marked backfilled.
- **No `client_credentials`.** A worker with no person behind it still uses a
  `clk_` key; [0006](0006-no-client-credentials-grant.md) stands.
