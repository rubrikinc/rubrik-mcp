# Run Rubrik MCP as a shared server (HTTP transport)

> **Preview.** HTTP transport is a public preview. It is on the
> `feat/http-transport-okta-xaa` branch and is not in the PyPI release yet.

By default, Rubrik MCP runs on one computer. The AI client starts it as a local
process and talks to it over stdio. In HTTP mode, you run one Rubrik MCP server
for your team. AI clients, agents and MCP gateways connect to it over the
network, and each user signs in with your identity provider.

## Choose your path

There are three ways to sign users in. **Most teams need only one.** Answer
these questions in order, and follow the first guide that fits:

1. **Does an MCP gateway or your own token service already sign users in and
   issue access tokens?**
   Yes: follow [Tokens from a gateway or token service](http-external-tokens.md).
2. **Do you use Okta, and do your AI agents support Okta Cross App Access
   (XAA)?**
   Yes: follow [Okta Cross App Access](http-okta-xaa.md).
3. **All other cases** (Okta, Entra ID or another OIDC provider, with AI clients
   such as Claude):
   follow [SSO sign-in](http-sso.md). This is the simplest path and the right
   choice for most teams.

Each guide is complete. It tells you which parts of this page to do first, and
it lists only the settings for that path. You can add a second path later. The
server can use more than one at the same time.

| Path | Who signs users in | Who issues the access token | Signing key needed |
|------|--------------------|-----------------------------|--------------------|
| [SSO sign-in](http-sso.md) | Your identity provider, on a page that the server shows | The MCP server | Yes |
| [Okta XAA](http-okta-xaa.md) | Okta, in the AI client | The MCP server, after Okta vouches for the user | Yes |
| [Gateway or token service](http-external-tokens.md) | Your gateway or token service | Your gateway or token service | No |

## How it works

Every path answers the same three questions:

| Question | Who answers it |
|----------|----------------|
| Who is this user? | Your identity provider. The MCP server never sees a password. |
| What can this user do on this server? | The MCP server, with scopes and the gating policy (`mcp-policy.json`). |
| What can the server do in RSC? | The RSC role of the server's service account. This is the upper limit. |

The paths differ only in how the answer to the first question gets to the
server safely.

### Scopes

A scope is a permission that the server gives to a user. The server has three:

| Scope | What it allows |
|-------|----------------|
| `rsc.read` | Read tools and read-only API queries. Every signed-in user gets it. |
| `rsc.write` | The write tools, if the gating policy also allows them. Write tools are off by default. |
| `rsc.workflows.admin` | Save and delete saved workflows. All users of the server share these workflows. |

`rsc.write` and `rsc.workflows.admin` include `rsc.read`.

> **Important:** scopes can only make access smaller. No scope can give a user
> more than the service account's RSC role allows.

## Before you start

You need:

1. An RSC account and permission to create service accounts.
2. Admin access to your identity provider (or your gateway).
3. A host or container platform that can run the server, with a TLS proxy,
   load balancer or MCP gateway in front of it.
4. A permanent HTTPS host name for the server, for example
   `https://mcp.example.com`.

> **Warning:** choose the host name with care. It becomes the server's issuer
> URL. Okta does not let you change the issuer URL without a reset of the
> connection.

## Part A: Prepare RSC (all paths)

1. In RSC, create a service account. Give it the least-privilege role that your
   users need. Download its JSON credentials file.

   *This does:* gives the server its RSC identity. *Why:* RSC does not accept
   user identities from the MCP server. Every user of this server acts with
   this account's RSC permissions.

2. Optional: create a second service account with a read-only role. Download
   its file too.

   *This does:* the server uses this account for every read, for every user.
   Only the write tools use the main account. *Why:* RSC itself then refuses
   any write that is attempted through a read, even if a setting at the MCP
   server is wrong. Some RSC operations change state even though they are
   queries, and this account blocks them.

> **Tip:** to keep groups of users apart (for example by region), run one
> server for each group. Give each server its own service account, with an RSC
> role that sees only that group's data.

## Part B: Deploy the server (all paths)

1. Start the server in HTTP mode:

   ```bash
   rubrik-mcp --transport http --host 0.0.0.0 --port 8000
   ```

   *This does:* starts the MCP endpoint at `/mcp`. *Why:* the default (stdio)
   works only on one computer.

2. Put a TLS proxy, load balancer or MCP gateway in front of the server, and
   send `https://mcp.example.com` to port 8000.

   *This does:* gives clients an HTTPS connection. *Why:* the server speaks
   plain HTTP. It must not be reachable without TLS.

3. Set these environment variables:

   | Variable | Required | What it does |
   |----------|----------|--------------|
   | `RUBRIK_MCP_ISSUER` | yes | The server's public HTTPS URL, for example `https://mcp.example.com`. The server accepts only tokens for this URL. |
   | `RSC_SERVICE_ACCOUNT_FILE` | yes | Path to the service account file from Part A, step 1. |
   | `RUBRIK_MCP_READ_SERVICE_ACCOUNT_FILE` | no | Path to the read-only service account file from Part A, step 2. |
   | `RUBRIK_MCP_SCOPES` | no | The upper limit on the scopes that the server can grant. Default: all three (`rsc.read rsc.write rsc.workflows.admin`). Your path's group settings decide which users get which scope. Set it to `rsc.read` to make the whole server read-only. |
   | `RUBRIK_MCP_CONFIG_DIR` | no | The folder for the server's files. Use persistent storage. |
   | `RUBRIK_MCP_TOKEN_TTL` | no | How long an access token is valid, in seconds (60 to 3600). Default 900. A shorter time limits the damage from a stolen token. |
   | `RUBRIK_MCP_ALLOWED_HOSTS` | no | More host names that the server accepts in the `Host` header. The server rejects other host names to block DNS rebinding attacks. |

The server checks its settings when it starts, and refuses to start if a setting
cannot work. For example:

- Authentication is off (`--auth none`), and the server does not listen only on
  a loopback address such as `127.0.0.1`.
- `RUBRIK_MCP_SCOPES` has a value that is not one of the three scopes.
- A group setting gives a scope that `RUBRIK_MCP_SCOPES` does not allow, so the
  setting can never take effect.

The error message names the setting to fix.

4. Store every secret as a mounted file, not as an environment variable. See [Secrets](http-secrets.md) for the list of secrets and how to rotate them.

5. Continue with the guide for your path.

## Part C: Connect an AI client and check the setup (all paths)

Do this part after you finish your path's guide.

1. In the AI client or gateway, add the MCP server URL
   `https://mcp.example.com/mcp`.
2. Sign in when the client asks.
3. As a user with only `rsc.read`, ask a question about your backups. Make sure
   that you get an answer.
4. As the same user, ask the agent to take a snapshot. Make sure that the server
   refuses it.
5. Open `mcp-audit.log` in the config folder. Make sure that each call shows the
   correct user, client and result.

## Common problems (all paths)

| Problem | Cause | Fix |
|---------|-------|-----|
| Users in a write group cannot write | The gating policy blocks the tool (write tools are off by default), or the user's token does not carry the group | Allow the tool in `mcp-policy.json`. Check your path's groups claim. |
| The server refuses to start | A setting is missing, or a setting cannot work (see Part B) | Read the error message. It names the setting. |
| Requests fail with a host error | The proxy sends a host name that the server does not expect | Add it to `RUBRIK_MCP_ALLOWED_HOSTS`. |

Each path guide has its own troubleshooting table too.

## Limits in this preview

1. Every user acts with the server's RSC service account. RSC audit logs show the
   service account. The MCP audit log shows the user.
2. Quorum Authorization in RSC does not cover service account actions.
3. The gating policy and saved workflows are shared by all users of one server.
4. SSO sign-in state is in memory and is not shared between replicas.
5. Testing so far is with Okta. Entra ID testing is not complete.
