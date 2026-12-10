# HTTP path: Okta Cross App Access (XAA)

Use this path when you use Okta and your AI agents support Okta Cross App
Access. If you are not sure, read [Choose your path](http.md#choose-your-path).

## How this path works

With XAA, Okta decides which AI agents can reach which apps. The user signs in
to the AI client with Okta. When the agent needs Rubrik MCP, Okta gives it a
signed statement (an ID-JAG) that says "an admin allows this agent to reach
this server for this user." The agent sends that statement to the server, and
the server issues a short-lived access token. Okta never connects to the
server. The server needs outbound access to Okta only, to get Okta's signing
keys.

With this path, scopes come from the agent's connection in Okta, not from user
groups.

## Steps

1. Do [Part A: Prepare RSC](http.md#part-a-prepare-rsc-all-paths) and
   [Part B: Deploy the server](http.md#part-b-deploy-the-server-all-paths).

2. Set up the [token signing key](http-signing-key.md).

3. In Okta, create the resource app. This is an OIDC web app that represents
   Rubrik MCP.

   *Why:* Okta needs an app to attach the XAA settings and user assignments to.

4. On the resource app's **Machine Assignments** tab, enable
   **Cross App Access (XAA)**. Set **Issuer URL** to the exact value of
   `RUBRIK_MCP_ISSUER`, including any trailing slash.

   *This does:* tells Okta to issue ID-JAGs for this server.

5. Make sure that a requesting app exists for the AI agent. This is an OIDC web
   app with the Authorization Code and Refresh Token grants. Many AI vendors
   supply their own Okta app for this.

   *Why:* the agent signs users in through this app.

6. On the server, register the agent:

   ```bash
   rubrik-mcp-xaa add-client <client_id>
   ```

   The command shows the client secret one time. Copy it now.

   *This does:* lets this agent exchange ID-JAGs at the server's `/token`
   endpoint. *Why:* the server accepts ID-JAGs only from clients that it knows.

7. In Okta, go to **Directory > AI Agents > Register AI agent**. Link the agent
   to the requesting app from step 5.

8. Add a resource connection from the agent to the resource app. Enter the
   client ID from step 6 and the scopes that this agent can have, for example
   `rsc.read`.

   *This does:* decides which agent can reach the server and with which scopes.
   The server also limits scopes to `RUBRIK_MCP_SCOPES`.

9. Activate the agent. All check marks must be green.

10. Assign your users to the resource app and to the requesting app.

    *Why:* Okta issues ID-JAGs only for assigned users.

11. On the server, set this environment variable:

    | Variable | Required | What it does |
    |----------|----------|--------------|
    | `RUBRIK_MCP_TRUSTED_ISSUERS` | yes | Your Okta org URL, for example `https://example.okta.com`. The server accepts ID-JAGs only from this issuer. Use the org URL, not a custom authorization server. |

12. Give the client ID and secret from step 6 to the AI agent.

13. Do [Part C: Connect an AI client and check the setup](http.md#part-c-connect-an-ai-client-and-check-the-setup-all-paths).

## Troubleshooting

| Problem | Cause | Fix |
|---------|-------|-----|
| Okta or the agent says the issuer does not match | The Issuer URL in Okta differs from `RUBRIK_MCP_ISSUER`, often by a trailing slash | Make the two values the same. |
| The agent cannot exchange its ID-JAG | The agent is not registered, or its secret is lost | Run `rubrik-mcp-xaa add-client` again and give the new secret to the agent. |
| The server rejects the ID-JAG issuer | `RUBRIK_MCP_TRUSTED_ISSUERS` names a custom authorization server | Use the Okta org URL. |
| The token has no scope | The resource connection in Okta has no scope that is also in `RUBRIK_MCP_SCOPES` | Add `rsc.read` (or more) to both. |
| Users get random 401 errors behind a load balancer | Replicas have different signing keys | Share one [signing key](http-signing-key.md). |
