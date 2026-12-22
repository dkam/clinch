# OIDC Private Key Setup

Clinch signs ID tokens, JWT access tokens and logout tokens with an RSA private key. **This key must persist across deployments**, or tokens stop being accepted. To change it on purpose, see [Key rotation](#key-rotation).

## Default: let Clinch generate it

If neither `OIDC_PRIVATE_KEY` nor Rails credentials supply a key, Clinch generates a 2048-bit key the first time it needs one and keeps it in the `oidc_signing_keys` table. There is nothing to set up.

The key is encrypted with keys derived from `SECRET_KEY_BASE`, like TOTP secrets, so a copy of the database alone can't sign tokens. It also means a backup needs both: restore the database with a different `SECRET_KEY_BASE` and Clinch can't read its key (or anyone's TOTP secret).

Supply a key yourself, as below, if you'd rather manage it outside Clinch. A key in `OIDC_PRIVATE_KEY` or credentials always wins over the stored one.

## Option 1: Environment Variable (Recommended for Docker)

### 1. Generate the key

```bash
# Generate a 2048-bit RSA key
openssl genrsa -out oidc_private_key.pem 2048

# View the key (you'll copy this)
cat oidc_private_key.pem
```

### 2. Store in your `.env` file

```bash
# .env (for local development)
OIDC_PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAyZ0qaICMiLVWSFs+ef9Xok3fzy0p6k/7D5TQzmxf7C2vQG7s
2Odmi8iAHLoaUBaFj70qTbaconWyMr8s+ah+qZwrwolTLUe23VrceVXvInU57hBL
...
-----END RSA PRIVATE KEY-----"
```

**Important:** Keep the quotes and include the full key with `-----BEGIN` and `-----END` lines.

### 3. For Docker Compose

`compose.yaml` passes `OIDC_PRIVATE_KEY` through from the `.env` file next to it,
so put the key there as in step 2, then recreate the container:

```bash
docker compose up -d
```

### 4. Verify it's loaded

```bash
# In Rails console
bin/rails runner "puts OidcJwtService.key_configured? ? 'Using your key' : 'Using a generated key'"
```

---

## Comparison

| Feature | ENV Variable | Rails Credentials |
|---------|-------------|-------------------|
| **Best for** | Docker, 12-factor | Simple deployments |
| **Key rotation** | By hand, in three steps | By hand, in three steps |
| **Per-environment** | Yes (dev/staging/prod can differ) | No (same key everywhere) |
| **Secrets manager** | Compatible (AWS Secrets, etc.) | Needs RAILS_MASTER_KEY |
| **Setup complexity** | Low | Medium |

**Recommendation:** Use ENV variable (`OIDC_PRIVATE_KEY`) for production with Docker.

---

## Security Best Practices

### DO:
- ✅ Keep the key between deployments
- ✅ Replace it at once if it may have leaked
- ✅ Store in secret manager (AWS Secrets Manager, 1Password, etc.)
- ✅ Use strong key (2048-bit RSA minimum)
- ✅ Backup the key securely
- ✅ Restrict access (only ops team)

### DON'T:
- ❌ Commit the key to git (except encrypted credentials)
- ❌ Share the key in Slack/email
- ❌ Swap the key without keeping the old one published (apps refuse tokens until they catch up)
- ❌ Store in `.env` if it's committed to git
- ❌ Use the same key for multiple environments

---

## Key rotation

Apps check Clinch's tokens against the keys listed at `/.well-known/jwks.json`,
and many keep a copy of that list. So a new key has to be listed before it is
used, and the old one has to stay listed until the last token it signed has
expired, which takes up to 24 hours.

### If Clinch generated the key

```bash
docker compose exec clinch bin/rails clinch:signing_key:rotate
```

This lists a new key straight away, starts signing with it 24 hours later, and
withdraws the old one 25 hours after that. Nobody is signed out and nothing
needs a restart.

### If the key may have leaked

Someone who has the key can sign in to your apps as anyone, so don't wait:

```bash
docker compose exec clinch bin/rails clinch:signing_key:replace
```

The old key is withdrawn at once. Apps refuse the tokens it signed, forged ones
included, as soon as they fetch the list again. Restart any app that keeps its
copy for longer. People may have to sign in to their apps again.

### If you supply the key

`OIDC_PREVIOUS_PRIVATE_KEY` names a second key that is listed but signs nothing.
(In Rails credentials, that is `oidc_previous_private_key`.) Its public half is
enough.

1. Generate the new key and set `OIDC_PREVIOUS_PRIVATE_KEY` to it. Recreate the
   container and wait a day, so that apps learn of it.
2. Swap the two: the new key in `OIDC_PRIVATE_KEY`, the old one in
   `OIDC_PREVIOUS_PRIVATE_KEY`. Recreate the container and wait another day.
3. Remove `OIDC_PREVIOUS_PRIVATE_KEY`.

If the key may have leaked, put a new one in `OIDC_PRIVATE_KEY`, leave
`OIDC_PREVIOUS_PRIVATE_KEY` empty, and recreate the container.

The same steps move you from a generated key to one of your own, except that the
generated key isn't listed once `OIDC_PRIVATE_KEY` is set. Expect apps to refuse
tokens signed before the change.

---

## Troubleshooting

### Checking which key is loaded

Check your setup:

```bash
# Is ENV set?
echo $OIDC_PRIVATE_KEY

# Can Rails load it?
bin/rails runner "puts ENV['OIDC_PRIVATE_KEY'].present? ? 'ENV set' : 'ENV missing'"

# Which key is in use? (prints the key ID, never the key)
bin/rails runner "puts OidcJwtService.jwks[:keys].first[:kid]"
```

### "invalid RSA key" error

- Make sure you include `-----BEGIN RSA PRIVATE KEY-----` header
- Ensure newlines are preserved (use quotes in ENV)
- Check for extra spaces or characters

### Different JWKS key ID on each restart

The key is changing between boots. Check that `OIDC_PRIVATE_KEY` isn't being set to different values, and that the database (the `storage/` volume) is persisted rather than recreated with the container.

### All tokens invalid after deployment

The key changed. You either:
- Changed the key without the steps in [Key rotation](#key-rotation)
- Removed `OIDC_PRIVATE_KEY`, so Clinch fell back to its stored key (or generated one)
- Restored the database with a different `SECRET_KEY_BASE`
- The key wasn't loaded correctly

Check logs for warnings and verify key is loaded:

```bash
docker compose logs clinch | grep OIDC
```
