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
| `--auth` | `RUBRIK_MCP_AUTH` | `okta` |

## Authentication

In HTTP mode every request must carry an Okta access token as
`Authorization: Bearer <token>`. The server is an OAuth resource server: it
validates tokens and never runs a login flow itself. It publishes Protected
Resource Metadata (RFC 9728) at `/.well-known/oauth-protected-resource/mcp`, and
a request without a valid token gets a `401` whose `WWW-Authenticate` header
points the client to that metadata.

`--auth none` turns authentication off. The server refuses this unless it is
bound to a loopback address.

| Variable | Required | Meaning |
|----------|----------|---------|
| `RUBRIK_MCP_OKTA_ISSUER` | yes | Issuer of the Okta custom authorization server, e.g. `https://acme.okta.com/oauth2/aus1a2b3c4d5` |
| `RUBRIK_MCP_RESOURCE_URL` | yes | Public URL of the MCP endpoint, e.g. `https://mcp.acme.com/mcp` |
| `RUBRIK_MCP_OKTA_AUDIENCE` | no | Expected `aud` claim. Defaults to `RUBRIK_MCP_RESOURCE_URL` |
| `RUBRIK_MCP_REQUIRED_SCOPES` | no | Scopes every token must carry, space- or comma-separated |
| `RUBRIK_MCP_ALLOWED_HOSTS` | no | Extra `Host` header values to accept, comma-separated. The resource URL's host is always allowed |

The server checks the token signature against the issuer's keys
(`<issuer>/v1/keys`), plus issuer, audience, expiry, and required scopes. The
token subject and client ID go into each audit log entry.

## How Cross App Access fits

With Cross App Access (XAA), the user's AI client gets a token for this server
through Okta, with no separate consent screen:

1. The user signs in to the AI client with Okta SSO.
2. The AI client exchanges the user's ID token at the Okta org authorization
   server for an Identity Assertion JWT Authorization Grant (ID-JAG), using
   RFC 8693 token exchange. Okta checks that an admin has allowed the AI client
   to connect to this resource.
3. The AI client presents the ID-JAG to the custom authorization server named
   in `RUBRIK_MCP_OKTA_ISSUER`, using the RFC 7523 `jwt-bearer` grant, and gets
   an access token.
4. The AI client calls `/mcp` with that access token.

Steps 1 to 3 happen between the client and Okta. The server sees only step 4,
so it validates XAA tokens the same way as any other Okta access token.

Okta setup:

- Create a custom authorization server whose audience matches
  `RUBRIK_MCP_OKTA_AUDIENCE` (or the resource URL).
- Add the scopes you list in `RUBRIK_MCP_REQUIRED_SCOPES`.
- Register the AI client as the requesting app and this server as the resource
  app, and set up the Cross App Access connection between them.
- Add an access policy rule that allows the JWT Bearer grant type.

## What the token does not change

The Okta token decides who may reach the MCP server. RSC API calls still use the
server's configured RSC credential (`RSC_SERVICE_ACCOUNT_FILE` and so on), so
every authenticated user acts with that service account's RSC permissions. Give
it a least-privilege role. The gating policy (`mcp-policy.json`) and saved
workflows are shared by every user of one server instance.
