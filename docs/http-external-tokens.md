# HTTP path: tokens from a gateway or token service

Use this path when another system already signs users in and issues access
tokens, for example your MCP gateway, Entra ID or your own token service. If
you are not sure, read [Choose your path](http.md#choose-your-path).

## How this path works

The other system signs users in and issues access tokens for Rubrik MCP. The
MCP server only checks each token: the signature, the issuer, the audience and
the expiry. The server issues no tokens itself, so it needs no signing key and
keeps no sign-in state. You can run as many replicas as you need.

## Steps

1. Do [Part A: Prepare RSC](http.md#part-a-prepare-rsc-all-paths) and
   [Part B: Deploy the server](http.md#part-b-deploy-the-server-all-paths).

2. In the other system, issue access tokens with this server as the audience.
   For Entra ID, this is usually an app ID URI such as `api://rubrik-mcp`.

   *Why:* the server refuses tokens for a different audience. This stops a
   token for another application from being used here.

3. Set these environment variables on the server:

   | Variable | Required | What it does |
   |----------|----------|--------------|
   | `RUBRIK_MCP_EXTERNAL_ISSUERS` | yes | The issuers whose tokens the server accepts, exactly as in the token's `iss` claim. |
   | `RUBRIK_MCP_EXTERNAL_AUDIENCE` | no | The audience that tokens must have. Default: `<issuer>/mcp`. |
   | `RUBRIK_MCP_EXTERNAL_JWKS_URI` | no | The URL of the issuer's signing keys, if the issuer publishes no discovery document. The server uses these keys to check token signatures. |
   | `RUBRIK_MCP_EXTERNAL_GROUPS_CLAIM` | no | The claim that holds groups. Default `groups`. |
   | `RUBRIK_MCP_READ_GROUPS` | yes | A token gets `rsc.read` from groups only when the user is in one of these groups (or a write or admin group). Set it to `*` only if every user who can get a token for this server may read RSC data. |
   | `RUBRIK_MCP_WRITE_GROUPS` | no | Groups whose members get `rsc.write`. |
   | `RUBRIK_MCP_WORKFLOW_ADMIN_GROUPS` | no | Groups whose members get `rsc.workflows.admin`. |

   You can also put `rsc.*` values in the token's `scope` or `scp` claim. The
   server honors them, up to `RUBRIK_MCP_SCOPES`.

4. Do [Part C: Connect an AI client and check the setup](http.md#part-c-connect-an-ai-client-and-check-the-setup-all-paths).

## Troubleshooting

| Problem | Cause | Fix |
|---------|-------|-----|
| Every token fails with an audience error | The token's `aud` claim differs from `RUBRIK_MCP_EXTERNAL_AUDIENCE` | Make the two values the same. |
| Every token fails with an issuer error | The token's `iss` claim differs from `RUBRIK_MCP_EXTERNAL_ISSUERS` | Copy the `iss` value exactly, including any trailing slash. |
| Tokens fail with a key error | The server cannot find the issuer's signing keys | Set `RUBRIK_MCP_EXTERNAL_JWKS_URI`. |
| Group settings have no effect | The token has no groups claim, or the claim has another name | Add groups to the token, or set `RUBRIK_MCP_EXTERNAL_GROUPS_CLAIM`. |
