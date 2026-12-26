# 0004 — Resource Indicators (RFC 8707), bound to the token and listed per client

**Status:** Accepted · **Date:** 2026-07-19 · **Amended:** 2026-12-27

## Decision

Clinch accepts the RFC 8707 `resource` parameter at `/oauth/authorize` and
`/oauth/device_authorization`, binds it to the issued token as its audience, and
reports it at introspection as `aud`. The value must be an absolute URI without a
fragment, and must be **on the client's own list** (`allowed_resources`), which an
administrator keeps. The list is empty by default. The **resource server enforces**
the audience when it introspects the token.

The user is told which resource a client is asking to reach, and is asked again when
the client names one they haven't been told about.

## Amendment, 2026-12-27

The first version was pass-through: any client could name any resource. The reasoning,
kept below, was that a token is worthless anywhere but its audience. That protects one
resource server from another's tokens, but not from the client choosing the audience.
A client with a user's consent could ask for a token for a service it had nothing to do
with, and since [0008](0008-forward-auth-access-tokens.md) such a token passes forward
auth as that user, with their groups. The consent page didn't mention it, and a user
who had already consented saw no page at all.

- `Application#may_request_resource?` decides. A client may also name a resource it
  serves itself (`resource_identifiers`). Scheme and host case, a default port and a
  trailing slash make no difference.
- It is checked at `/oauth/authorize`, `/oauth/device_authorization`, on approval of a
  device code, and on every refresh, so taking a resource off the list ends a client's
  access when its current access token expires.
- The resources a user has been told about are kept on their consent
  (`resources_granted`). An application that skips consent skips this too, but not the
  list.
- A client that registers itself ([0003](0003-dynamic-client-registration.md)) starts
  with an empty list, as it starts with no groups; an administrator sets both.
- The upgrade fills each existing client's list with the resources it holds live tokens
  for. Those lists should be looked over.

This is a list per client, not a registry of resource servers: clinch still doesn't
know what is behind a URI.

## Context

Without an audience, an access token minted for one API could be replayed against
another API that also trusts clinch (the confused-deputy problem). RFC 8707 lets the
client name the target (`resource=https://c2a2.example.com`); the token is then bound
to that audience and is useless elsewhere.

Two ways to handle the value were weighed at first:

- **Pass-through (chosen then, since amended):** validate the URI syntax, store it, report it as `aud`.
  Enforcement is at the resource server, which already validates tokens via
  introspection ([0001](0001-opaque-vs-jwt-access-tokens.md)) and simply checks
  `aud == <its own identifier>`. A token bound to an arbitrary audience is worthless
  anywhere that isn't that audience, so no clinch-side registry is needed.
- **Registry-gated (not chosen):** reject unknown resources with `invalid_target`.
  Catches typos early but requires clinch to model and maintain resource-server
  identities, which it does not have today.

## Implementation notes

- `resource` is threaded from the authorize / device_authorization request onto the
  authorization/device code, then onto the access and refresh tokens, and is carried
  across refresh rotation so re-issued tokens keep the audience.
- Invalid resources, and ones the client may not name, are rejected with `error=invalid_target` (redirect for authorize,
  JSON 400 for device_authorization). Validation lives in
  `OidcController#valid_resource_indicator?` (absolute URI, no fragment) and
  `Application#may_request_resource?`.
- Introspection returns `aud = access_token.resource` when bound, falling back to the
  client_id when no resource indicator was used.
- Binding happens at authorization time and is carried through; token-time `resource`
  narrowing is not implemented (not needed for the MCP / device flows).

## Consequences

- Tokens can be scoped to a single resource server, closing the cross-service replay
  path — enforced where it belongs, at the resource server.
- Completes the clinch-side OAuth surface MCP connectors rely on (with DCR
  [0003](0003-dynamic-client-registration.md) and introspection). The remaining MCP
  piece, Protected Resource Metadata (RFC 9728), lives on the resource server.
