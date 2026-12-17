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
| `rsc.read` | Read tools and read-only API queries. SSO sign-in and gateway tokens: members of `RUBRIK_MCP_READ_GROUPS` (see Part B). Okta XAA: the users you assign to the app in Okta. |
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
5. A TLS certificate and key for the server itself, for example from your
   internal certificate authority or cert-manager. The proxy uses it to
   connect to the server over TLS.

> **Warning:** choose the host name with care. It becomes the server's issuer
> URL, `https://<host name>`, with no path and no trailing slash. With Okta,
> you enter the host name in the **Rubrik MCP** catalog app, and Okta builds
> the issuer URL from it. To change the host name later, you must update the
> Okta app and the server together.

## Part A: Prepare RSC (all paths)

1. In RSC, create a service account. Give it the least-privilege role that your
   users need. Download its JSON credentials file.

   *This does:* gives the server its RSC identity. *Why:* RSC does not accept
   user identities from the MCP server. Every user of this server acts with
   this account's RSC permissions.

2. Create a second service account with a read-only role. Download its file
   too. This account is required in HTTP mode.

   *This does:* the server uses this account for every read, for every user.
   Only the write tools use the main account. *Why:* a user who can only read
   never acts through the main account, and RSC itself refuses any write that
   is attempted through a read, even if a setting at the MCP server is wrong.
   Some RSC operations change state even though they are queries, and this
   account blocks them. The server refuses to start without it.

> **Tip:** to keep groups of users apart (for example by region), run one
> server for each group. Give each server its own service account, with an RSC
> role that sees only that group's data.

## Part B: Deploy the server (all paths)

1. Mount the server's TLS certificate and key as files, and start the server
   in HTTP mode:

   ```bash
   export RUBRIK_MCP_TLS_CERT_FILE=/etc/rubrik-mcp/tls.crt
   export RUBRIK_MCP_TLS_KEY_FILE=/etc/rubrik-mcp/tls.key
   rubrik-mcp --transport http --host 0.0.0.0 --port 8443
   ```

   *This does:* starts the MCP endpoint at `/mcp`, over HTTPS (TLS 1.2 or
   later). *Why:* access tokens, codes and client secrets must not cross any
   network in clear text, also not the network between the proxy and the
   server. When authentication is on and the server listens on an address
   other than loopback, the server refuses to start without TLS.

   > **Note:** a proxy in the same pod or on the same host can connect over
   > plain HTTP. For that, start the server with `--host 127.0.0.1`. If a
   > service mesh already encrypts the traffic to the server (mutual TLS), set
   > `RUBRIK_MCP_ALLOW_PLAIN_HTTP=true` instead of the certificate settings.

   > **Note:** the server reads the certificate when it starts. After you
   > replace the certificate, restart the server.

2. Put a TLS proxy, load balancer or MCP gateway in front of the server, and
   send `https://mcp.example.com` to `https://<server>:8443`. Configure the
   proxy to check the server's certificate.

   *This does:* gives clients an HTTPS connection with your public
   certificate, and encrypts the second hop too. *Why:* each network hop must
   use TLS that is checked on its own. The proxy must use TLS 1.2 or later.

3. Set these environment variables:

   | Variable | Required | What it does |
   |----------|----------|--------------|
   | `RUBRIK_MCP_ISSUER` | yes | The server's public HTTPS URL, for example `https://mcp.example.com`. The server accepts only tokens for this URL. |
   | `RSC_SERVICE_ACCOUNT_FILE` | yes | Path to the service account file from Part A, step 1. The server does not accept `RSC_CLIENT_SECRET` in HTTP mode. |
   | `RUBRIK_MCP_READ_SERVICE_ACCOUNT_FILE` | yes | Path to the read-only service account file from Part A, step 2. |
   | `RUBRIK_MCP_TLS_CERT_FILE`, `RUBRIK_MCP_TLS_KEY_FILE` | yes, off loopback | The server's TLS certificate (it can include the chain) and its unencrypted PEM private key. The key must be RSA 2048 or larger, EC P-256, P-384 or P-521, or Ed25519. The server refuses a weaker key, and a key file that other users can read. |
   | `RUBRIK_MCP_ALLOW_PLAIN_HTTP` | no | `true` allows plain HTTP on an address other than loopback. Use it only when a service mesh encrypts traffic to the server. |
   | `RUBRIK_MCP_READ_GROUPS` | yes, for SSO sign-in and gateway tokens | Only members of these groups (or of the write or admin groups) get any scope. The read-only service account can see your whole RSC organization, so the server refuses to start without this setting on these paths. Set it to `*` only if every user who can sign in to your identity provider may read RSC data. For Okta XAA, assign the app in Okta to the right users instead. |
   | `RUBRIK_MCP_AUDIT_LOG` | no | `file` (default) writes `mcp-audit.log` in the config folder. `stdout` writes audit entries to standard output, so that your platform sends them to your SIEM. |
   | `FORWARDED_ALLOW_IPS` | no | Addresses of your proxies. The server then takes the client address for audit entries from the proxy's `X-Forwarded-For` header. Default `127.0.0.1`. |
   | `RUBRIK_MCP_SCOPES` | no | The upper limit on the scopes that the server can grant. Default: all three (`rsc.read rsc.write rsc.workflows.admin`). Your path's group settings decide which users get which scope. Set it to `rsc.read` to make the whole server read-only. |
   | `RUBRIK_MCP_CONFIG_DIR` | no | The folder for the server's files. Use persistent storage. |
   | `RUBRIK_MCP_TOKEN_TTL` | no | How long an access token is valid, in seconds (60 to 3600). Default 900. A shorter time limits the damage from a stolen token. |
   | `RUBRIK_MCP_ALLOWED_HOSTS` | no | More host names that the server accepts in the `Host` header. The server rejects other host names to block DNS rebinding attacks. |

The server checks its settings when it starts, and refuses to start if a setting
cannot work. For example:

- Authentication is off (`--auth none`), and the server does not listen only on
  a loopback address such as `127.0.0.1`.
- The server listens on an address other than loopback without TLS (see step 1).
- RSC credentials are set, but `RUBRIK_MCP_READ_SERVICE_ACCOUNT_FILE` is not.
- A secret comes from an environment variable (`RSC_CLIENT_SECRET`,
  `RUBRIK_MCP_OIDC_CLIENT_SECRET`) instead of a file.
- The server listens on an address other than loopback, and the signing key
  is not a mounted file (`RUBRIK_MCP_SIGNING_KEY_FILE`).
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

## Production requirements (all paths)

1. **Encrypt the config folder at rest.** It holds the signing key (if you do
   not mount it from a secret store), the client registry and, with the
   default setting, the audit log with user email addresses. Use an encrypted
   volume.
2. **Send the audit log to your SIEM.** Set `RUBRIK_MCP_AUDIT_LOG=stdout`, or
   forward `mcp-audit.log`. *Why:* the people who run the server must not be
   able to change the record of what they did. Keep audit entries for at least
   one year, or longer if your policy requires it. The server rotates the file
   at 10 MB and keeps three old files, so forward it before the oldest file is
   deleted.
3. **Okta XAA: run exactly one replica, and keep the config folder on
   persistent storage.** The server records each Okta identity assertion it
   accepts in `xaa-replay.jsonl` in the config folder, so it refuses a second
   use of the same assertion, also after a restart. Other replicas do not see
   the file. Sticky routing does not help here: it routes by what the caller
   sends, so a person who copies an assertion can reach another replica. See
   [Limits](#limits-in-this-preview).
4. **Know how to remove one user at once.** If a user's account is
   compromised or the user leaves, run
   `rubrik-mcp-xaa revoke-user <subject>` on a host that shares the config
   folder. Get the subject from the user's audit entries (`sub`). The server
   then refuses every access token, refresh token, sign-in session and Okta
   assertion that was issued to that user before that moment, on its next
   request. A new sign-in still works, so also disable the user in your
   identity provider.
5. **Know where admin changes are recorded.** The server watches the client
   registry and the revocation file. It writes each change that it sees
   (`client_registry_added`, `client_registry_removed`,
   `client_registry_changed`, `user_revoked`) to its own audit stream, with
   the OS user that the CLI recorded. It also sees an edit made without the
   CLI. At start it records the full list of clients and revoked users
   (`admin_state_loaded`). With `RUBRIK_MCP_AUDIT_LOG=stdout`, these entries
   go to your SIEM, where the operator cannot change them.
6. **Decommission.** When you stop using a server, delete its service accounts
   in RSC, delete the OIDC app in your identity provider, and delete the
   signing key, the client registry and the config folder. Keep the audit log
   for its retention period.

## Common problems (all paths)

| Problem | Cause | Fix |
|---------|-------|-----|
| Users in a write group cannot write | The gating policy blocks the tool (write tools are off by default), or the user's token does not carry the group | Allow the tool in `mcp-policy.json`. Check your path's groups claim. |
| The server refuses to start | A setting is missing, or a setting cannot work (see Part B) | Read the error message. It names the setting. |
| Requests fail with a host error | The proxy sends a host name that the server does not expect | Add it to `RUBRIK_MCP_ALLOWED_HOSTS`. |
| The proxy cannot connect to the server | The proxy uses plain HTTP, or does not trust the server's certificate | Connect over HTTPS, and give the proxy the certificate authority that signed the server's certificate. |

Each path guide has its own troubleshooting table too.

## Limits in this preview

1. Every user acts with the server's RSC service account. RSC audit logs show the
   service account. The MCP audit log shows the user.
2. Quorum Authorization in RSC does not cover service account actions.
3. The gating policy and saved workflows are shared by all users of one server.
4. SSO sign-in state is in memory and is not shared between replicas. For
   SSO sign-in, run one replica or use sticky sessions.
5. The check that each Okta identity assertion (ID-JAG) is used only once
   covers one replica. It survives a restart (`xaa-replay.jsonl`), but other
   replicas do not see it. For XAA, run exactly one replica. A shared replay
   store for several replicas is planned before general availability.
6. A refresh does not read the user's groups again. A change to a user's
   groups takes effect at the next sign-in (default 8 hours,
   `RUBRIK_MCP_SESSION_HOURS`). To remove a user at once, use
   `rubrik-mcp-xaa revoke-user` (see Production requirements). Okta XAA has
   no refresh token: Okta checks the user again for each new assertion, at
   least every 15 minutes.
7. Testing so far is with Okta. Entra ID testing is not complete.
