# Secrets for the HTTP server

In HTTP mode, one Rubrik MCP server holds the secrets for your whole team.
This page lists each secret, tells you where to keep it, and tells you how to
rotate it and how to cut off access fast.

## The secrets

| Secret | What it does | Setting | Needed for |
|--------|--------------|---------|------------|
| RSC service account | Lets the server call RSC. Its RSC role is the upper limit for every user. | `RSC_SERVICE_ACCOUNT_FILE` | All paths |
| Read-only RSC service account | Used for every read, for every user. Only the write tools use the main account. | `RUBRIK_MCP_READ_SERVICE_ACCOUNT_FILE` | All paths (required) |
| Token signing key | Signs the access tokens that the server issues. See [token signing key](http-signing-key.md). | `RUBRIK_MCP_SIGNING_KEY_FILE` | SSO sign-in, Okta XAA |
| OIDC client secret | Lets the server sign users in through your identity provider. | `RUBRIK_MCP_OIDC_CLIENT_SECRET_FILE` | SSO sign-in |
| TLS key | Lets the server serve HTTPS to your proxy. | `RUBRIK_MCP_TLS_KEY_FILE` | All paths, off loopback |
| DCR initial access token | Lets a client register itself at `/register`, if you turn dynamic client registration on. | `RUBRIK_MCP_DCR_INITIAL_ACCESS_TOKEN_FILE` | SSO sign-in, only with DCR on |
| Registered client secrets | Let registered AI clients get tokens. The server makes each secret with `secrets.token_urlsafe(32)` (256 bits) and stores only its SHA-256 hash. | `xaa-clients.json` in the config folder | SSO sign-in, Okta XAA |

In HTTP mode the server keeps the RSC access tokens of both service accounts
in process memory only. It never writes them to disk, and every tool call
shares them, so the server signs in to RSC once per service account and again
only when a token expires. (In stdio mode, the server keeps the token in
`~/.rsc/token_cache_<hash>.json`, mode `0600`, so separate runs reuse it.)

The server never puts a secret or an access token in a tool result or in the
audit log. It sends the RSC secret only to the RSC token endpoint.

## Where to keep them

1. Keep each secret in your secret store, for example a Kubernetes secret or a
   vault.

2. Mount each secret into the server as a file, and point the setting at the
   file.

   *Why:* environment variables are visible to anything that can inspect the
   process or the container definition. A mounted file is not.

3. Give each file mode `0600`, or `0400`. For a Kubernetes secret mount, use
   `defaultMode: 0400`, or `0440` with `fsGroup` if the container does not run
   as the file's owner.

   *Why:* the server refuses to start if other users can read the signing key,
   the TLS key or a secret file.

In HTTP mode the server does not accept secrets from environment variables. It
refuses to start if `RSC_CLIENT_SECRET` or `RUBRIK_MCP_OIDC_CLIENT_SECRET` is
set. Off loopback, it also refuses to create a signing key in the config folder:
mount the key from your secret store.

## Rotate a secret

Rotate each secret on a schedule, for example every month, and at once if you
think a secret leaked.

### RSC service account (main or read-only)

1. In RSC, rotate the service account's client secret and download the new
   file.

   *This does:* RSC revokes the access tokens that it issued with the old
   secret. The server's next call with a cached token gets an HTTP 401 error.

2. Replace the mounted file with the new file.

3. Do nothing else. The server reads the credential file each time it needs a
   new token. When RSC rejects the cached token, the server drops it, gets a
   new token with the new secret and retries the call.

> **Note:** this automatic refresh needs rubrik-mcp 0.13.20261130 or later.
> On an earlier version, delete `~/.rsc/token_cache_*.json` on the server after
> step 2. Otherwise calls fail until the cached token expires (12 hours by
> default).

### Token signing key

1. Make a new key (see [token signing key](http-signing-key.md)).
2. Replace the mounted key on every replica.
3. Restart every replica.

*This does:* all tokens that the server issued become invalid. AI clients get
new tokens on their next request.

### TLS certificate and key

1. Get a new certificate and key from your certificate authority.
2. Replace the mounted files.
3. Restart the server. It reads the certificate only when it starts.

### OIDC client secret

1. In your identity provider, create a new client secret for the Rubrik MCP
   app.
2. Replace the mounted secret file.
3. Restart the server.
4. In your identity provider, delete the old secret.

### Registered client secrets

1. Run `rubrik-mcp-xaa add-client <client_id>` with a new client ID, and give the
   new secret to the AI client.
2. Run `rubrik-mcp-xaa remove-client <old_client_id>`.

*This does:* the old secret stops working at once. The server reads the client
registry on each request, so no restart is needed. The command writes
`client_added` and `client_removed` entries, with your operating system user,
to `mcp-audit.log` in the config folder.

## Cut off access fast

If a secret leaks, or a server is compromised:

1. **RSC access:** delete the service account in RSC, or rotate its secret.

   *This does:* RSC revokes every access token issued for that account. The
   next call with any of those tokens fails, even before the token expires.
   Personal access tokens work the same way.

2. **Access to the MCP server:** replace the token signing key and restart, so
   every issued MCP token stops working. In your identity provider, remove the
   affected users or AI agents from the app.

3. **Review:** read `mcp-audit.log` for the affected users and clients, and
   the RSC audit log for the service account.

## Limits

1. RSC service accounts have only static secrets. There are no short-lived
   credentials or workload identity for them yet.
2. Quorum Authorization in RSC does not apply to service account actions. The
   service account's RSC role is the hard limit.
