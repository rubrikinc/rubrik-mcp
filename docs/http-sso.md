# HTTP path: SSO sign-in

Use this path with Okta, Entra ID or another OIDC provider, when your users
connect from AI clients such as Claude. This is the simplest path and the right
choice for most teams. If you are not sure, read
[Choose your path](http.md#choose-your-path).

## How this path works

The server is an app in your identity provider. When an AI client connects, the
server sends the user to your identity provider to sign in. After sign-in, the
server issues the AI client a short-lived access token, with scopes from the
user's groups. This is the standard MCP OAuth flow, so most AI clients support
it with no extra setup.

## Steps

1. Do [Part A: Prepare RSC](http.md#part-a-prepare-rsc-all-paths) and
   [Part B: Deploy the server](http.md#part-b-deploy-the-server-all-paths).

2. Set up the [token signing key](http-signing-key.md).

3. In your identity provider, create an OIDC web app for Rubrik MCP.

   *Why:* the server signs users in through this app.

4. Set the app's sign-in redirect URI to `<issuer>/callback`, and set its
   initiate login URI to `<issuer>/login`.

   *This does:* sends users back to the server after sign-in.

5. Configure the app to send the user's groups in the ID token. In Okta, add
   the `groups` scope. Entra ID sends group object IDs, not group names.

   *Why:* the server uses groups to decide who gets `rsc.write` and
   `rsc.workflows.admin`.

6. Assign the users or groups who can sign in.

   *This does:* every assigned user gets `rsc.read`. To limit `rsc.read` to
   some of the assigned users, also set `RUBRIK_MCP_READ_GROUPS` (step 7).

7. Set these environment variables on the server:

   | Variable | Required | What it does |
   |----------|----------|--------------|
   | `RUBRIK_MCP_OIDC_ISSUER` | yes | Your identity provider's issuer, for example `https://example.okta.com` or `https://login.microsoftonline.com/<tenant>/v2.0`. The server finds the provider's sign-in and key endpoints from it. |
   | `RUBRIK_MCP_OIDC_CLIENT_ID` | yes | The client ID of the app from step 3. |
   | `RUBRIK_MCP_OIDC_CLIENT_SECRET_FILE` | yes | Path to a file that holds the client secret, for example a mounted secret. The server does not accept the secret from an environment variable. See [Secrets](http-secrets.md). |
   | `RUBRIK_MCP_OIDC_SCOPES` | no | The scopes that the server asks your identity provider for. Default `openid profile email`. For Okta, add `groups`. |
   | `RUBRIK_MCP_OIDC_GROUPS_CLAIM` | no | The ID token claim that holds groups. Default `groups`. |
   | `RUBRIK_MCP_READ_GROUPS` | no | If set, only members of these groups (or of the write or admin groups) can sign in. Other users see a "No access" page. |
   | `RUBRIK_MCP_WRITE_GROUPS` | no | Groups whose members get `rsc.write`. On Entra ID, use group object IDs. |
   | `RUBRIK_MCP_WORKFLOW_ADMIN_GROUPS` | no | Groups whose members get `rsc.workflows.admin`. |
   | `RUBRIK_MCP_SESSION_HOURS` | no | How long a sign-in lasts before the user must sign in again. Default 8. |
   | `RUBRIK_MCP_DCR_ENABLED` | no | `true` turns on dynamic client registration at `/register`. Default off. Keep it off unless you need it: Claude and most clients use a Client ID Metadata Document instead. |
   | `RUBRIK_MCP_DCR_INITIAL_ACCESS_TOKEN_FILE` | with DCR | Path to a file that holds a random token of at least 32 characters, for example from `openssl rand -base64 33`. A client must send it as `Authorization: Bearer <token>` to register. The server refuses to start with DCR on and no token. |

8. Decide how AI clients identify themselves:

   - **Claude and other clients that use a Client ID Metadata Document:** do
     nothing. The client ID is an HTTPS URL that describes the client. Users
     approve the client on a consent page the first time.
   - **Other clients:** register each one:

     ```bash
     rubrik-mcp-xaa add-client <client_id> --redirect-uri <url>
     ```

     Add `--public` for a client that cannot keep a secret. Registered clients
     skip the consent page.

> **Note:** the server keeps sign-in sessions, authorization codes and refresh
> tokens in memory. They are lost on restart and are not shared between
> replicas. Run one replica, or use sticky sessions on the load balancer.

9. Do [Part C: Connect an AI client and check the setup](http.md#part-c-connect-an-ai-client-and-check-the-setup-all-paths).

## Troubleshooting

| Problem | Cause | Fix |
|---------|-------|-----|
| The identity provider says the redirect URI is wrong | The app's redirect URI is not `<issuer>/callback` | Set it to `<issuer>/callback`, with the exact issuer value. |
| Users get random 401 errors behind a load balancer | Sign-in state is on another replica, or replicas have different signing keys | Use one replica or sticky sessions. Share one [signing key](http-signing-key.md). |
| All users must sign in again after a restart | Sign-in state is in memory, or the server made a new key | Expected for sign-in state. Mount a fixed [signing key](http-signing-key.md). |
| Group settings have no effect | The ID token has no groups, or Entra ID sends object IDs | Add the `groups` scope (Okta). Use object IDs (Entra ID). |
| A client says it is not registered | The client does not use a Client ID Metadata Document | Run `rubrik-mcp-xaa add-client` for it. |
