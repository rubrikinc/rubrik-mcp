# HTTP transport and Okta Cross App Access

By default the server runs over stdio, launched by the MCP client on the same
machine. Use the streamable HTTP transport to run it as a network service.

```bash
rubrik-mcp --transport http --host 0.0.0.0 --port 8000
```

The MCP endpoint is `/mcp`. The server is stateless, so you can run more than
one replica behind a load balancer. Put a TLS-terminating proxy in front of it;
the server itself speaks plain HTTP.

| Flag | Environment variable | Default |
|------|----------------------|---------|
| `--transport` | `RUBRIK_MCP_TRANSPORT` | `stdio` |
| `--host` | `RUBRIK_MCP_HOST` | `127.0.0.1` |
| `--port` | `RUBRIK_MCP_PORT` | `8000` |
| `--auth` | `RUBRIK_MCP_AUTH` | `xaa` |

## Authentication: Okta Cross App Access

In HTTP mode the server uses Okta Cross App Access (XAA). The server is its own
OAuth authorization server as well as the MCP resource server. Okta does not
issue the access token for this server; Okta vouches for the user, and the
server issues the token.

1. The user signs in to the AI client (the requesting app) with Okta.
2. The AI client exchanges its Okta refresh token at the Okta org authorization
   server for an Identity Assertion JWT Authorization Grant (ID-JAG). The
   ID-JAG's audience is this server's issuer URL. Okta checks that an admin has
   allowed this AI agent to connect to this server.
3. The AI client posts the ID-JAG to this server's `/token` endpoint with the
   `jwt-bearer` grant, authenticating with a client ID and secret that this
   server issued to it.
4. The server checks the ID-JAG against Okta's signing keys (issuer, `typ`,
   signature, audience, expiry, client ID) and returns a short-lived access
   token that it signs itself. It never issues a refresh token; when the access
   token expires the client gets a new ID-JAG.
5. The AI client calls `/mcp` with that access token.

Okta never connects to the server. The server needs outbound access to Okta to
fetch signing keys, and the AI client needs to reach `/token` and `/mcp`. If
every AI client runs inside your network, the server can use a private hostname.

| Variable | Required | Meaning |
|----------|----------|---------|
| `RUBRIK_MCP_ISSUER` | yes | This server's issuer URL, e.g. `https://mcp.acme.com`. Must match the **Issuer URL** on the resource app in Okta exactly, including any trailing slash. Okta does not let you change it without resetting the connection. |
| `RUBRIK_MCP_TRUSTED_ISSUERS` | yes | The identity providers whose identity assertions (ID-JAGs) the server accepts, space- or comma-separated, each exactly as it appears in the assertion's `iss` claim. For Okta, this is your org URL, e.g. `https://acme.okta.com`, not a custom authorization server. `RUBRIK_MCP_OKTA_ORG` still works as an older name. |
| `RUBRIK_MCP_RESOURCE_URL` | no | The MCP endpoint URL. Defaults to `<issuer>/mcp`. |
| `RUBRIK_MCP_SCOPES` | no | Scopes the server grants. Default `rsc.read`. |
| `RUBRIK_MCP_TOKEN_TTL` | no | Access token lifetime in seconds, 60 to 3600. Default 900. |
| `RUBRIK_MCP_ALLOWED_HOSTS` | no | Extra `Host` header values to accept, comma-separated. |

`--auth none` turns authentication off. The server refuses this unless it is
bound to a loopback address.

### Endpoints

| Path | Purpose |
|------|---------|
| `/mcp` | MCP endpoint. Requires `Authorization: Bearer <access token>`. |
| `/token` | Redeems an ID-JAG for an access token. |
| `/.well-known/oauth-authorization-server` | Authorization server metadata, including the `id-jag` grant profile. |
| `/.well-known/oauth-protected-resource/mcp` | Protected Resource Metadata (RFC 9728). |

### Server state

These files live in the config directory (`RUBRIK_MCP_CONFIG_DIR`), mode `0600`:

- `xaa-signing-key.pem` signs access tokens. The server creates it on first
  start. If you run more than one replica, give them all the same key.
- `xaa-clients.json` lists the AI agents allowed to redeem ID-JAGs, with hashed
  secrets.

Register an AI agent with:

```bash
rubrik-mcp-xaa add-client <client_id>
```

The command prints the client secret once. Enter the client ID in Okta as the
AI agent's client ID in the resource connection, and give both values to the AI
client.

### Okta setup

1. **Resource app** (OIDC web app representing this server). On the Machine
   Assignments tab, edit the **Cross-app access (XAA)** card, enable it, and set
   **Issuer URL** to `RUBRIK_MCP_ISSUER`.
2. **Requesting app** (OIDC web app representing the AI client) with the
   Authorization Code and Refresh Token grants.
3. **AI agent** linked to the requesting app, with a resource connection to the
   resource app. The client ID in the resource connection is the one from
   `rubrik-mcp-xaa add-client`. Activate the agent.
4. Assign your users to both apps.

`examples/xaa_requesting_app.py` runs the whole flow from a laptop against a
local server.

## SSO sign-in and MCP OAuth

The server can also act as an OIDC application of your identity provider (Okta,
Entra ID, or another OIDC provider). This gives users a sign-in and landing page
(the SSO part an identity provider's app catalog expects), and it lets AI clients
connect with the standard MCP OAuth authorization code flow. Use it for identity
providers that do not issue ID-JAGs (for example Entra ID today) and for AI
clients that do not support Cross App Access.

| Variable | Required | Meaning |
|----------|----------|---------|
| `RUBRIK_MCP_OIDC_ISSUER` | to enable | Issuer of your identity provider, e.g. `https://acme.okta.com` or `https://login.microsoftonline.com/<tenant>/v2.0` |
| `RUBRIK_MCP_OIDC_CLIENT_ID` | yes | Client ID of the app for this server in your identity provider |
| `RUBRIK_MCP_OIDC_CLIENT_SECRET` | yes | Its client secret |
| `RUBRIK_MCP_OIDC_SCOPES` | no | Scopes to request. Default `openid profile email`. For Okta, add `groups` to receive group names. |
| `RUBRIK_MCP_OIDC_GROUPS_CLAIM` | no | ID token claim that holds groups. Default `groups`. |
| `RUBRIK_MCP_WRITE_GROUPS` | no | Groups whose members get `rsc.write` |
| `RUBRIK_MCP_WORKFLOW_ADMIN_GROUPS` | no | Groups whose members get `rsc.workflows.admin` |
| `RUBRIK_MCP_SESSION_HOURS` | no | How long a sign-in lasts before the user must sign in again. Default 8. |
| `RUBRIK_MCP_DCR_ENABLED` | no | `true` to allow dynamic client registration. Default off. |

In your identity provider, set the app's sign-in redirect URI to
`<issuer>/callback` and its initiate login URI to `<issuer>/login`. Decide who
can sign in by assigning users or groups to the app. Every user who can sign in
gets `rsc.read`; the group settings above add `rsc.write` and
`rsc.workflows.admin`. Entra ID sends group object IDs, not names, so list the IDs.

AI clients identify themselves in one of three ways:

- A Client ID Metadata Document (the client ID is an https URL), as Claude does.
  No setup.
- A client you register: `rubrik-mcp-xaa add-client <id> --redirect-uri <url>`
  (add `--public` for a client without a secret). Enter the client ID, and the
  secret if there is one, in the AI client.
- Dynamic client registration, when `RUBRIK_MCP_DCR_ENABLED` is `true`.

Users approve each new CIMD or dynamically registered client on a consent screen.
Clients you register skip it. Access tokens last up to `RUBRIK_MCP_TOKEN_TTL`;
refresh tokens rotate on each use and stop working when the sign-in expires.
Sign-in sessions, codes, and refresh tokens are held in memory, so they are lost
on restart and are not shared between replicas.

## Access tokens from an external authorization server

The server can also accept access tokens that another authorization server
issued: an enterprise identity provider, the token service of an API gateway,
or a company's internal JWT service. The MCP specification allows the
authorization server to be separate from the MCP server, with one condition:
the token must name this MCP server as its audience. The server refuses tokens
issued for anything else.

| Variable | Required | Meaning |
|----------|----------|---------|
| `RUBRIK_MCP_EXTERNAL_ISSUERS` | to enable | Issuers whose access tokens `/mcp` accepts, space- or comma-separated, exactly as in the token's `iss` claim |
| `RUBRIK_MCP_EXTERNAL_AUDIENCE` | no | The audience the tokens must carry. Default: `RUBRIK_MCP_RESOURCE_URL`. For Entra ID this is usually the app ID URI, such as `api://rubrik-mcp`. |
| `RUBRIK_MCP_EXTERNAL_JWKS_URI` | no | Key set URL, for a single issuer that publishes no discovery document |
| `RUBRIK_MCP_EXTERNAL_GROUPS_CLAIM` | no | Claim that holds groups. Default `groups`. |

The server finds each issuer's signing keys through its discovery document
(OpenID Connect discovery, then RFC 8414), unless `RUBRIK_MCP_EXTERNAL_JWKS_URI`
is set. Every valid token gets `rsc.read`. `RUBRIK_MCP_WRITE_GROUPS` and
`RUBRIK_MCP_WORKFLOW_ADMIN_GROUPS` add scopes by group, and `rsc.*` values in
the token's `scope` or `scp` claim are honored as well. `rsc.write` and
`rsc.workflows.admin` both include `rsc.read`.

If the server issues no tokens itself (no XAA trusted issuers and no OIDC
sign-in), its Protected Resource Metadata names the first external issuer as
the authorization server, and `/token` is not served.

## What the token does not change

Okta decides who may reach the MCP server. RSC API calls still use the server's
configured RSC credential (`RSC_SERVICE_ACCOUNT_FILE` and so on), so every
authenticated user acts with that service account's RSC permissions. Give it a
least-privilege role. The gating policy (`mcp-policy.json`) and saved workflows
are shared by every user of one server instance.
