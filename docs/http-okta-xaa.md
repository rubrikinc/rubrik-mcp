# HTTP path: Okta Cross App Access (XAA)

Use this path when you use Okta and your AI agents support Okta Cross App
Access. If you are not sure, read [Choose your path](http.md#choose-your-path).

## How this path works

With XAA, Okta decides which AI agents can reach which apps. The user signs in
to the AI client with Okta. When the agent needs Rubrik MCP, Okta gives it a
signed statement (an ID-JAG) that says "an admin allows this agent to reach
this server for this user." The agent sends that statement to your server, and
your server issues a short-lived access token. Okta never connects to your
server. The server needs outbound access to Okta only, to get Okta's signing
keys.

With this path, scopes come from the agent's connection in Okta, not from user
groups.

You run your own Rubrik MCP server. The **Rubrik MCP** app in the Okta
Integration Network (OIN) catalog connects your Okta org to that server: when
you add the app, you give Okta your server's host name, and Okta builds every
URL from it. The same app also gives you
[SSO sign-in](http-sso.md), so one Okta app covers both paths.

## Before you start

Choose your server's host name, for example `mcp.example.com`. Okta builds the
server's issuer URL as `https://<host name>`. On the server,
`RUBRIK_MCP_ISSUER` must be exactly that value: no path, and no trailing slash.

> **Warning:** Okta compares the issuer URL byte for byte. If
> `RUBRIK_MCP_ISSUER` differs from `https://<host name>` in any character, Okta
> issues ID-JAGs that the server refuses.

## Steps

1. Do [Part A: Prepare RSC](http.md#part-a-prepare-rsc-all-paths) and
   [Part B: Deploy the server](http.md#part-b-deploy-the-server-all-paths).
   Set `RUBRIK_MCP_ISSUER` to `https://<host name>`.

2. Set up the [token signing key](http-signing-key.md).

3. In the Okta Admin Console, go to **Applications > Applications > Browse App
   Catalog**. Find **Rubrik MCP**, and click **Add Integration**.

4. In **Rubrik MCP server host name**, enter your host name, for example
   `mcp.example.com`. Do not enter `https://` or a path. Save the app.

   *This does:* Okta builds the issuer URL (`https://<host name>`), the
   resource URL (`https://<host name>/mcp`) and the sign-in URLs for your
   server. *Why:* every customer runs a separate server, so the app needs to
   know which one is yours.

5. Open the app's **Machine Assignments** tab, select **Callers**, and enable
   **Cross App Access (XAA)**.

   *This does:* tells Okta to issue ID-JAGs for your server. The issuer URL
   and the scopes (`rsc.read`, `rsc.write`, `rsc.workflows.admin`) come from
   the catalog app. You cannot edit them here. The server's own settings decide
   which of these scopes it grants (see step 9).

6. Make sure that a requesting app exists for the AI agent. This is an OIDC web
   app with the Authorization Code and Refresh Token grants. Many AI vendors
   supply their own Okta app for this.

   *Why:* the agent signs users in through this app.

7. On the server, register the agent:

   ```bash
   rubrik-mcp-xaa add-client <client_id>
   ```

   The command shows the client secret one time. Copy it now.

   *This does:* lets this agent exchange ID-JAGs at your server's `/token`
   endpoint. *Why:* your server accepts ID-JAGs only from clients that it
   knows. No central registration exists, because the server is yours.

8. In Okta, go to **Directory > AI Agents > Register AI agent**. Link the agent
   to the requesting app from step 6.

9. Add a resource connection from the agent to the **Rubrik MCP** app. Enter
   the client ID from step 7 and the scopes that this agent can have, for
   example `rsc.read`.

   *This does:* decides which agent can reach your server and with which
   scopes. The server also limits scopes to `RUBRIK_MCP_SCOPES`.

10. Activate the agent. All check marks must be green.

11. Assign your users to the **Rubrik MCP** app and to the requesting app.

    *Why:* Okta issues ID-JAGs only for assigned users. This is also how you
    decide who can use the server at all.

12. On the server, set this environment variable:

    | Variable | Required | What it does |
    |----------|----------|--------------|
    | `RUBRIK_MCP_TRUSTED_ISSUERS` | yes | Your Okta org URL, for example `https://example.okta.com`. The server accepts ID-JAGs only from this issuer. Use the org URL, not a custom authorization server. |

13. Give the client ID and secret from step 7 to the AI agent.

14. Do [Part C: Connect an AI client and check the setup](http.md#part-c-connect-an-ai-client-and-check-the-setup-all-paths).

## Troubleshooting

| Problem | Cause | Fix |
|---------|-------|-----|
| Okta or the agent says the issuer does not match | `RUBRIK_MCP_ISSUER` is not exactly `https://<host name>` (often a trailing slash or a path), or the host name in the Okta app is wrong | Make `RUBRIK_MCP_ISSUER` exactly `https://<host name>`, with the same host name as in the Okta app. |
| You cannot connect the agent to the Rubrik MCP app | XAA is not enabled on the app's Machine Assignments tab | Do step 5. |
| The agent cannot exchange its ID-JAG | The agent is not registered on the server, or its secret is lost | Run `rubrik-mcp-xaa add-client` again and give the new secret to the agent. Remove the old client with `rubrik-mcp-xaa remove-client`. |
| The server rejects the ID-JAG issuer | `RUBRIK_MCP_TRUSTED_ISSUERS` names a custom authorization server | Use the Okta org URL. |
| The token has no scope | The resource connection in Okta has no scope that is also in `RUBRIK_MCP_SCOPES` | Add `rsc.read` (or more) to both. |
| Users get random 401 errors behind a load balancer | Replicas have different signing keys, or a used ID-JAG reached another replica | Run exactly one replica for XAA. The check that each ID-JAG is used once covers one replica. |
