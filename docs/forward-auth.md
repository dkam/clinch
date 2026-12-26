# Forward Authentication

## Overview

Forward authentication allows a reverse proxy (like Caddy, Nginx, Traefik) to delegate authentication decisions to a separate service. Clinch implements this pattern to provide SSO for multiple applications.

## Key Implementation Details

### Tip 1: Forward URL Configuration ✅

Clinch includes the original destination URL in the redirect parameters:

```ruby
login_params = {
  rd: original_url,    # redirect destination
  rm: request.method   # request method
}
login_url = "#{base_url}/signin?#{login_params.to_query}"
```

Example: `https://clinch.example.com/signin?rd=https://metube.example.com/&rm=GET`

### Tip 2: A Cookie for Each App, Set on the App's Own Host ✅

Clinch's session cookie (`clinch_session_id`, `__Host-clinch_session_id` over HTTPS) stays on Clinch's own host. Each app behind ForwardAuth gets a cookie of its own, `clinch_app_session` (`__Host-clinch_app_session` over HTTPS), which `/api/verify` sets on the app's host with no `Domain`. The browser sends it to that host alone. Nothing is set on the parent domain ([ADR 0009](decisions/0009-forward-auth-cookie-per-host.md)).

```ruby
cookies.signed["__Host-clinch_app_session"] = {
  value: {"session_token" => session.token, "host" => "metube.example.com"},
  httponly: true,
  same_site: :lax,
  secure: true,
  path: "/"            # no domain: this host only
}
```

The signed value names the host as well as the session, and `/api/verify` refuses the cookie at any other host. An app that copies its own cookie can't use it at another app, nor as a session on Clinch itself. The cookie lasts as long as the session, and signing out ends every app's cookie at once.

Because the cookie is set on the app's host, apps don't have to share a parent domain with Clinch.

Earlier versions set a single `clinch_forward_auth` cookie on the parent domain, which every app received and could replay at every other. It is no longer accepted, and Clinch deletes it when a browser brings one to Clinch's host.

### Tip 3: One-Time Tokens Carry the Session to Each App ✅

An app can't read Clinch's session cookie, so signing in hands the session over with a one-time token in the URL:

1. A browser without the app's cookie reaches `/api/verify`, which gives it a short-lived `clinch_app_signin` cookie on the app's host and sends it to `/signin?rd=<the app URL>&fa_state=<that cookie's value>`.
2. A browser already signed in to Clinch goes straight back. Otherwise it signs in first. Either way it returns with a token tied to that state: `https://metube.example.com/?fa_token=abc123...`. Tokens are issued only for hosts that an active ForwardAuth app covers, and only with a state.
3. The proxy asks `/api/verify` again. Clinch finds the token, checks that the browser presents the state cookie it is tied to, uses both up, and checks the session, the user and the app's groups as usual.
4. `/api/verify` answers with a `302` to the same URL without the token, setting the app's cookie. The proxy returns that response to the browser, headers and all.
5. From then on the cookie is enough: `200 OK` with the user's headers.

A browser signed in to Clinch sees only redirects, once per app per session.

**Where the token is read:** from `X-Forwarded-Uri`, and from the query of the `/api/verify` request itself. Caddy's plain `uri /api/verify` passes the app's query string on to `/api/verify`. Traefik, and Caddy given a query of its own (`uri /api/verify?rd=...`), pass it only in `X-Forwarded-Uri`.

**Security features:**
- Tokens expire after 60 seconds, and are used up by their first exchange
- A token is bound to the host it was issued for, and refused at any other (it stays valid for its own host)
- A token is tied to the browser `/api/verify` sent to sign in, and refused in any other: it is exchanged only alongside that browser's `clinch_app_signin` cookie (`__Host-` prefixed over HTTPS)
- A user the app turns away gets a `403` and no cookie
- The browser is sent on only to a path on the host it asked for, over `https` in production whatever `X-Forwarded-Proto` says; if `X-Forwarded-Uri` isn't a path, the request goes through and the token stays in the address bar

**What the proxy must do:** send `X-Forwarded-Host` and `X-Forwarded-Uri`, and return a non-2xx response from `/api/verify` to the browser whole, `Set-Cookie` included. Caddy's `forward_auth` and Traefik's `forwardAuth` do this by default. nginx's `auth_request` treats any status other than 2xx, 401 and 403 as an error, so nginx needs configuration of its own to pass the redirect and its cookie on. That hasn't been tested.

## Implementation Overview

### Forward Auth Pattern

**Standard Forward Auth Approach:**
- Returns `302 Found` or `303 See Other` with `Location` header
- Direct browser redirects to authentication service
- Uses HTTP status codes to communicate authentication state

**Clinch Current Implementation:**
- Returns `302 Found` directly to login URL, for a browser (a request whose `Accept` includes `text/html`)
- Returns `401 Unauthorized` with a `WWW-Authenticate: Bearer` challenge to anything else, such as a CLI or `fetch()`, which can't use a sign-in page
- Includes `rd` (redirect destination) and `rm` (request method) parameters
- Uses a cookie for each app, set on the app's own host and bound to it

## How Clinch Forward Auth Works

### Authentication Flow

1. **User visits** `https://metube.example.com/`
2. **Caddy forwards** to `http://clinch:3000/api/verify?rd=https://clinch.example.com`
3. **Clinch checks the app's cookie**:
   - **If it has one for this host**: Returns `200 OK` with user headers
   - **If not**: Returns `302 Found` to login URL with redirect parameters and a state, setting a short-lived state cookie on MEtube's host (or `401` to a client that doesn't ask for HTML)
4. **Browser follows redirect** to Clinch login page
5. **User logs in** (with TOTP if enabled), or is already signed in:
   - Rails creates the session, if there isn't one, with its cookie on Clinch's host
   - **Rails generates one-time token**, tied to the state, and appends it to redirect URL
   - User is redirected to: `https://metube.example.com/?fa_token=abc123...`
6. **Browser follows redirect** → Caddy makes forward auth request with token and state cookie
7. **Clinch exchanges the token** → `302` to `https://metube.example.com/`, setting MEtube's cookie
8. **Token and state cookie are deleted** → subsequent requests use MEtube's cookie
9. **Caddy forwards to MEtube** with proper authentication headers

### Response Headers

**Successful Authentication (200 OK):**
```
X-Remote-User: user@example.com
X-Remote-Email: user@example.com
X-Remote-Groups: media-managers,users
X-Remote-Admin: false
```

These are the default names; an application can rename or turn off any of
them in its header configuration. Whatever they are called, tell the proxy to
copy every one your app reads (`copy_headers` in Caddy, `authResponseHeaders`
in Traefik). The proxy then replaces any copy the client sent with Clinch's,
or drops it when Clinch sends none. A header the proxy isn't told about passes
through from the client untouched, so an app that trusts it can be fed a
forged identity.

**Caddy 2.10.0 to 2.11.1:** `copy_headers` doesn't drop a client's copy of a
header when Clinch's response leaves it out, as it does `X-Remote-Username` for
users without a username (CVE-2026-30851). Use Caddy 2.11.2 or later.

**Redirect to Login (302 Found):**
```
Location: https://clinch.example.com/signin?rd=https://metube.example.com/&rm=GET
```

**Not a browser (401 Unauthorized):**
```
WWW-Authenticate: Bearer
{"error": "Authentication required"}
```

When the application accepts OAuth access tokens, the challenge also names
where to find out how to log in:
```
WWW-Authenticate: Bearer resource_metadata="https://tuber.example.com/.well-known/oauth-protected-resource"
```

### Bearer Credentials

`Authorization: Bearer` is checked before any cookie, and takes either:

- a `clk_` **API key**, made by a user for one application. It carries the
  groups ticked when it was made.
- an **OAuth access token**, if the application has *Accept OAuth access
  tokens* on. The token must have been requested with `resource` set to the
  origin being reached (`https://tuber.example.com`), and its scopes decide
  which headers are sent. See
  [ADR 0008](decisions/0008-forward-auth-access-tokens.md).

For a token-accepting application, route the RFC 9728 metadata path to Clinch
on the application's own origin, past forward auth:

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

## Caddy Configuration

```caddyfile
# Clinch SSO (main authentication server)
clinch.example.com {
    reverse_proxy clinch:3000
}

# MEtube (protected by Clinch)
metube.example.com {
    forward_auth clinch:3000 {
        uri /api/verify?rd=https://clinch.example.com
        copy_headers X-Remote-User X-Remote-Email X-Remote-Name X-Remote-Username X-Remote-Groups X-Remote-Admin
    }

    handle {
        reverse_proxy * {
            to http://192.168.2.223:8081
            header_up X-Real-IP {remote_host}
        }
    }
}
```

## Key Files

- **Forward Auth Controller**: `app/controllers/api/forward_auth_controller.rb`
- **Authentication Logic**: `app/controllers/concerns/authentication.rb`
- **Caddy Examples**: `docs/caddy-example.md`
- **Implementation Details**: See technical documentation below

## Testing

```bash
# Test forward auth endpoint directly
curl -v http://localhost:3000/api/verify?rd=https://clinch.example.com

# Should return 401: curl doesn't ask for HTML. Add -H 'Accept: text/html'
# to see the 302 redirect to the login page a browser gets.
# Or 200 OK if you have a valid session cookie
```

## Security Considerations

### Content Security Policy (CSP)

Clinch includes a comprehensive Content Security Policy to prevent Cross-Site Scripting (XSS) attacks by controlling which resources can be loaded by the browser.

**What CSP Prevents:**
- Malicious script injection attacks
- Unauthorized resource loading
- Clickjacking through iframe protection
- Data exfiltration through unauthorized connections

**CSP Features:**
- **Strict script control**: Only allows scripts from same origin or HTTPS
- **Nonce support**: Allows specific inline scripts with cryptographic nonces
- **Frame protection**: Prevents clickjacking attacks
- **Resource restrictions**: Controls images, fonts, styles, and media sources
- **Violation reporting**: Monitors and logs attempted XSS attacks

**Development vs Production:**
- **Development**: Report-only mode for debugging CSP violations
- **Production**: Full enforcement with violation logging

### DNS Rebinding Protection

Clinch includes built-in DNS rebinding protection for enhanced security in all deployment scenarios.

**What is DNS Rebinding?**
DNS rebinding attacks trick a victim's browser into accessing internal network resources by manipulating DNS responses, potentially allowing attackers to probe your authentication system.

**Clinch's Protection Layers:**
1. **Rails Host Validation**: Blocks unauthorized domains at the application level
2. **Infrastructure Security**: Caddy/Reverse proxy provides additional protection
3. **Environment-Specific Configuration**: Adapts to your deployment scenario

### Deployment Scenarios

#### Scenario 1: Same Docker Compose (Recommended)
```yaml
# docker-compose.yml
services:
  caddy:
    # ... caddy configuration

  clinch:
    image: reg.tbdb.info/clinch:latest
    environment:
      - CLINCH_HOST=auth.aapamilne.com
      - CLINCH_DOCKER_SERVICE_NAME=clinch  # Enable service name access
      - CLINCH_ALLOW_INTERNAL_IPS=true     # Allow backup IP access
      - CLINCH_ALLOW_LOCALHOST=false
```

**Caddy Configuration:**
```caddyfile
metube.aapamilne.com {
    forward_auth clinch:3000 {  # Docker service name (preferred)
        uri /api/verify
        copy_headers X-Remote-User X-Remote-Email X-Remote-Name X-Remote-Username X-Remote-Groups X-Remote-Admin
    }

    handle {
        reverse_proxy * {
            to http://192.168.2.223:8081
        }
    }
}
```

**Security Benefits:**
- ✅ Docker network isolation prevents external access
- ✅ Service names resolve to unpredictable internal IPs
- ✅ Natural DNS rebinding protection
- ✅ Application-level host validation as backup

#### Scenario 2: Separate Docker Composes (Current Setup)
```yaml
# clinch-compose/.env
CLINCH_HOST=auth.aapamilne.com
CLINCH_ALLOW_INTERNAL_IPS=true
CLINCH_ALLOW_LOCALHOST=false
CLINCH_DOCKER_SERVICE_NAME=
```

**Caddy Configuration:**
```caddyfile
metube.aapamilne.com {
    forward_auth 192.168.2.246:3000 {  # IP access across composes
        uri /api/verify
        copy_headers X-Remote-User X-Remote-Email X-Remote-Name X-Remote-Username X-Remote-Groups X-Remote-Admin
    }
}
```

**Security Benefits:**
- ✅ Rails host validation blocks unauthorized domains
- ✅ Only allows private IP ranges and your domain
- ✅ Defense in depth (application + infrastructure security)

#### Scenario 3: External Deployment
```yaml
# Production environment
environment:
  - CLINCH_HOST=auth.example.com
  - CLINCH_ALLOW_INTERNAL_IPS=false  # Stricter for external
  - CLINCH_ALLOW_LOCALHOST=false
```

**Caddy Configuration:**
```caddyfile
app.example.com {
    forward_auth auth.example.com:3000 {  # External domain only
        uri /api/verify
        copy_headers X-Remote-User X-Remote-Email X-Remote-Name X-Remote-Username X-Remote-Groups X-Remote-Admin
    }
}
```

**Security Benefits:**
- ✅ Only allows your external domain
- ✅ Blocks internal IP access
- ✅ Maximum security for public deployments

### Host Validation Environment Variables

| Variable | Default | Purpose | Recommended Setting |
|----------|---------|---------|-------------------|
| `CLINCH_HOST` | `auth.aapamilne.com` | Primary domain | Always set to your auth domain |
| `CLINCH_DOCKER_SERVICE_NAME` | `nil` | Docker service name | Set to service name in same compose |
| `CLINCH_ALLOW_INTERNAL_IPS` | `false` | Allow private IPs | `true` for internal, `false` for external |
| `CLINCH_ALLOW_LOCALHOST` | `false` | Allow localhost access | `true` for development only |

### Security Architecture

Clinch provides **defense in depth** security with multiple protection layers:

**Application-Level Security:**
- Host validation prevents unauthorized domain access
- Session-based authentication with secure cookies
- Rate limiting on sensitive endpoints
- Input validation and sanitization
- Content Security Policy (CSP) prevents XSS attacks

**Infrastructure Security:**
- Docker network isolation
- Reverse proxy access control
- SSL/TLS encryption
- Private network restrictions

**Benefits of Multi-Layer Security:**
- If infrastructure security fails, application security still protects
- Flexible deployment options without compromising security
- Environment-specific configuration for different threat models

## Troubleshooting

### Common Issues

1. **Authentication Loop** (app → `/signin` → app, over and over): the browser isn't keeping the app's cookie.
   - Check that the proxy returns `/api/verify`'s `302` to the browser with its `Set-Cookie` header, and sends `X-Forwarded-Uri`. Caddy's `forward_auth` and Traefik's `forwardAuth` do both by default.
   - In production the cookie is `Secure` (`__Host-clinch_app_session`), so the app must be served over HTTPS.
   - Look for "one-time token exchanged" in Clinch's log. "gave no path to send the browser on to" means `X-Forwarded-Uri` is missing.
2. **Signed in to Clinch, but sent through `/signin` at each app**: expected, once per app per session. A browser already signed in comes straight back without seeing a page.
3. **Caddy Connection**: Ensure service name/IP resolves from your Caddy container
4. **Host Validation Errors**:
   - **Problem**: "Blocked host: [host]" errors in logs
   - **Solution**: Check `CLINCH_HOST` and other environment variables
   - **Debug**: Verify your Caddy configuration matches allowed hosts
5. **DNS Rebinding Protection**:
   - **Problem**: Legitimate requests blocked as "unauthorized host"
   - **Solution**: Ensure your deployment scenario matches environment variables
   - **Debug**: Check Rails logs for host validation messages

### Debug Logging

Every refusal is logged with its reason, which is also sent to the proxy as `X-Auth-Reason`.

**Key log messages to watch for:**
- `"ForwardAuth: Unauthorized - No session cookie"`: no cookie for this host. Expected on a browser's first visit to each app. A cookie issued for a different host also counts as none.
- `"ForwardAuth: one-time token exchanged for <host>'s cookie for user <email>"`: a browser was handed the app's cookie after signing in.
- `"ForwardAuth: one-time token used for <host>, but X-Forwarded-Uri gave no path to send the browser on to"`: the proxy didn't send `X-Forwarded-Uri`, so the cookie can't reach the browser.
- `"ForwardAuth: Unauthorized - Invalid session"` or `"Session expired"`: the cookie's session has ended, so the cookie is deleted.

## Other References

- https://www.reddit.com/r/selfhosted/comments/1hybe81/i_wanted_to_implement_my_own_forward_auth_proxy/
- https://www.kevinsimper.dk/posts/implementing-a-forward_auth-proxy-tips-and-details