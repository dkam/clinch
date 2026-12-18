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

### Tip 2: A Forward-Auth Cookie on the Root Domain ✅

Clinch's session cookie (`session_id`) stays on Clinch's own host. While any ForwardAuth application exists, sign-in also sets a second cookie, `clinch_forward_auth`, on the root domain, and `/api/verify` reads only that one:

```ruby
def extract_root_domain(host)
  # clinch.example.com -> .example.com
  # app.example.co.uk -> .example.co.uk
  # localhost -> nil (no domain restriction)
end

cookies.signed[:clinch_forward_auth] = {
  value: session.id,
  httponly: true,
  same_site: :lax,
  secure: Rails.env.production?,
  domain: ".example.com"  # Available to all subdomains
}
```

The browser sends the forward-auth cookie to:
- `metube.example.com` (protected app)
- `sonarr.example.com` (protected app)

Rails signs a cookie for its name, so an app that copies `clinch_forward_auth` can't use it as a session on Clinch itself. It lasts as long as the session. A browser that is signed in to Clinch but reaches an app without the cookie is sent to `/signin`, given the cookie, and sent straight back.

### Tip 3: Race Condition Solution with One-Time Tokens ✅

**Problem**: After successful authentication, there's a race condition where the browser immediately follows the redirect to the protected application, but the reverse proxy makes a forward auth request before the browser has processed and started sending the new session cookie.

**Solution**: Clinch uses a one-time token system to bridge this timing gap:

```ruby
# During authentication (authentication.rb)
def create_forward_auth_token(session_obj)
  token = SecureRandom.urlsafe_base64(32)

  # Store token for 30 seconds
  Rails.cache.write("forward_auth_token:#{token}", session_obj.id, expires_in: 30.seconds)

  # Add token to redirect URL
  if session[:return_to_after_authenticating].present?
    original_url = session[:return_to_after_authenticating]
    uri = URI.parse(original_url)
    query_params = URI.decode_www_form(uri.query || "").to_h
    query_params['fa_token'] = token
    uri.query = URI.encode_www_form(query_params)
    session[:return_to_after_authenticating] = uri.to_s
  end
end
```

```ruby
# In forward auth verification (forward_auth_controller.rb)
def check_forward_auth_token
  token = params[:fa_token]
  return nil unless token.present?

  session_id = Rails.cache.read("forward_auth_token:#{token}")
  return nil unless session_id

  session = Session.find_by(id: session_id)
  return nil unless session && !session.expired?

  # Delete token immediately (one-time use)
  Rails.cache.delete("forward_auth_token:#{token}")

  Rails.logger.info "ForwardAuth: Valid one-time token used for session #{session_id}"
  session_id
end
```

**How it works:**
1. User authenticates → Rails sets the session and forward-auth cookies + generates one-time token
2. Token gets appended to redirect URL: `https://metube.example.com/?fa_token=abc123...`
3. Browser follows redirect → Caddy makes forward auth request with token
4. Forward auth validates token → authenticates user immediately
5. Token is deleted (one-time use) → subsequent requests use normal cookies

**Security Features:**
- Tokens expire after 30 seconds
- One-time use (deleted after validation)
- Secure random generation
- Session validation before token acceptance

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
- Uses a forward-auth cookie on the root domain for cross-subdomain authentication

## How Clinch Forward Auth Works

### Authentication Flow

1. **User visits** `https://metube.example.com/`
2. **Caddy forwards** to `http://clinch:3000/api/verify?rd=https://clinch.example.com`
3. **Clinch checks session**:
   - **If authenticated**: Returns `200 OK` with user headers
   - **If not authenticated**: Returns `302 Found` to login URL with redirect parameters (or `401` to a client that doesn't ask for HTML)
4. **Browser follows redirect** to Clinch login page
5. **User logs in** (with TOTP if enabled):
   - Rails creates session and sets the forward-auth cookie on the root domain
   - **Rails generates one-time token** and appends to redirect URL
   - User is redirected to: `https://metube.example.com/?fa_token=abc123...`
6. **Browser follows redirect** → Caddy makes forward auth request with token
7. **Clinch validates one-time token** → authenticates user immediately
8. **Token is deleted** → subsequent requests use the forward-auth cookie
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

1. **Authentication Loop**: Check that the `clinch_forward_auth` cookie is set on the root domain, and that the app is under that domain
2. **Session Not Shared**: Verify `extract_root_domain` is working correctly
3. **Caddy Connection**: Ensure service name/IP resolves from your Caddy container
4. **Race Condition After Authentication**:
   - **Problem**: Forward auth fails immediately after login due to cookie timing
   - **Solution**: One-time tokens automatically bridge this gap
   - **Debug**: Look for "ForwardAuth: Valid one-time token used" in logs
5. **Host Validation Errors**:
   - **Problem**: "Blocked host: [host]" errors in logs
   - **Solution**: Check `CLINCH_HOST` and other environment variables
   - **Debug**: Verify your Caddy configuration matches allowed hosts
6. **DNS Rebinding Protection**:
   - **Problem**: Legitimate requests blocked as "unauthorized host"
   - **Solution**: Ensure your deployment scenario matches environment variables
   - **Debug**: Check Rails logs for host validation messages

### Debug Logging

Enable debug logging in `forward_auth_controller.rb` to see:
- Headers received from Caddy
- Domain extraction results
- Redirect URLs being generated
- Token validation during race condition resolution

```ruby
Rails.logger.info "ForwardAuth Headers: Host=#{host}, X-Forwarded-Host=#{original_host}"
Rails.logger.info "Setting 302 redirect to: #{login_url}"
Rails.logger.info "ForwardAuth: Valid one-time token used for session #{session_id}"
Rails.logger.info "Authentication: Added forward auth token to redirect URL: #{url}"
```

**Key log messages to watch for:**
- `"Authentication: Added forward auth token to redirect URL"` - Token generation during login
- `"ForwardAuth: Valid one-time token used for session X"` - Successful race condition resolution
- `"ForwardAuth: Session cookie present: false"` - Cookie timing issue (should be resolved by token)

## Other References

- https://www.reddit.com/r/selfhosted/comments/1hybe81/i_wanted_to_implement_my_own_forward_auth_proxy/
- https://www.kevinsimper.dk/posts/implementing-a-forward_auth-proxy-tips-and-details