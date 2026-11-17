"""Minimal Cross App Access requesting app, for testing rubrik-mcp's HTTP mode locally.

It plays the AI client:

1. Signs you in to Okta (authorization code + PKCE) in your browser and gets a
   refresh token.
2. Exchanges the refresh token at the Okta org authorization server for an
   ID-JAG whose audience is the MCP server's issuer.
3. Redeems the ID-JAG at the MCP server's /token endpoint for an access token.
4. Calls /mcp: initialize, then tools/list.

Environment:

    XAA_OKTA_ORG            https://integrator-123456.okta.com
    XAA_OKTA_CLIENT_ID      Requesting app (OIDC web app) client ID in Okta
    XAA_OKTA_CLIENT_SECRET  Requesting app client secret
    XAA_MCP_ISSUER          MCP server issuer (default http://localhost:8000)
    XAA_MCP_CLIENT_ID       Client ID from `rubrik-mcp-xaa add-client`
    XAA_MCP_CLIENT_SECRET   Its secret
    XAA_SCOPE               Scope to request (default rsc.read)
    XAA_RESOURCE            Resource indicator for the ID-JAG (default <issuer>/mcp; "" omits it)
    XAA_CA_BUNDLE           CA file to trust for the MCP server, e.g. a local
                            proxy's root certificate. Okta calls use the default store.

The Okta requesting app needs the sign-in redirect URI
http://localhost:8765/callback and the Authorization Code + Refresh Token grants.
"""

import base64
import hashlib
import http.server
import json
import os
import secrets
import sys
import threading
import urllib.parse
import webbrowser

import httpx

REDIRECT_PORT = 8765
REDIRECT_URI = f"http://localhost:{REDIRECT_PORT}/callback"


def env(name, default=None):
    value = os.environ.get(name, default)
    if not value:
        sys.exit(f"set {name}")
    return value


def peek(token):
    """Decode a JWT payload without checking it, for display only."""
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def show(step, resp):
    if resp.status_code >= 400:
        print(f"\n[{step}] HTTP {resp.status_code}\n{resp.text}")
        sys.exit(1)


def sign_in(org, client_id, client_secret):
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(16)
    result = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            q = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
            # Ignore anything that is not Okta's redirect (favicon, probes).
            if parsed.path != "/callback" or not ({"code", "error"} & q.keys()):
                self.send_response(404)
                self.end_headers()
                return
            result.update(q)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Signed in. You can close this tab.")

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("localhost", REDIRECT_PORT), Handler)
    srv.timeout = 1

    def wait_for_callback():
        while not result:
            srv.handle_request()

    t = threading.Thread(target=wait_for_callback)
    t.start()
    url = f"{org}/oauth2/v1/authorize?" + urllib.parse.urlencode({
        "client_id": client_id, "response_type": "code", "redirect_uri": REDIRECT_URI,
        "scope": "openid profile email offline_access", "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256",
    })
    print(f"[1] Opening browser for Okta sign-in:\n    {url}")
    webbrowser.open(url)
    t.join()
    srv.server_close()
    if "error" in result:
        sys.exit(f"[1] Okta error: {result['error']}: {result.get('error_description')}")
    if result.get("state") != state:
        sys.exit("[1] state mismatch")
    r = httpx.post(f"{org}/oauth2/v1/token", data={
        "grant_type": "authorization_code", "code": result["code"], "redirect_uri": REDIRECT_URI,
        "code_verifier": verifier, "client_id": client_id, "client_secret": client_secret,
    })
    show("1 sign-in", r)
    tokens = r.json()
    if "refresh_token" not in tokens:
        sys.exit("[1] no refresh token: enable the Refresh Token grant on the requesting app")
    print(f"[1] Signed in as {peek(tokens['id_token']).get('email')}")
    return tokens["refresh_token"]


def main():
    org = env("XAA_OKTA_ORG").rstrip("/")
    okta_id, okta_secret = env("XAA_OKTA_CLIENT_ID"), env("XAA_OKTA_CLIENT_SECRET")
    issuer = env("XAA_MCP_ISSUER", "http://localhost:8000")
    mcp_id, mcp_secret = env("XAA_MCP_CLIENT_ID"), env("XAA_MCP_CLIENT_SECRET")
    scope = env("XAA_SCOPE", "rsc.read")

    refresh = sign_in(org, okta_id, okta_secret)

    exchange = {
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "requested_token_type": "urn:ietf:params:oauth:token-type:id-jag",
        "subject_token": refresh,
        "subject_token_type": "urn:ietf:params:oauth:token-type:refresh_token",
        "audience": issuer, "scope": scope,
        "client_id": okta_id, "client_secret": okta_secret,
    }
    # The resource parameter must match a resource identifier configured on the
    # Okta resource app. XAA_RESOURCE="" omits it.
    resource = os.environ.get("XAA_RESOURCE", f"{issuer.rstrip('/')}/mcp")
    if resource:
        exchange["resource"] = resource
    r = httpx.post(f"{org}/oauth2/v1/token", data=exchange)
    if r.status_code == 400 and "invalid_target" in r.text and "resource" in exchange:
        print(f"[2] invalid_target with resource={resource}; retrying without resource")
        exchange.pop("resource")
        r = httpx.post(f"{org}/oauth2/v1/token", data=exchange)
    show("2 ID-JAG exchange", r)
    id_jag = r.json()["access_token"]
    print(f"[2] ID-JAG claims: {json.dumps(peek(id_jag), indent=2)}")

    mcp_http = httpx.Client(verify=os.environ.get("XAA_CA_BUNDLE") or True)
    meta = mcp_http.get(f"{issuer.rstrip('/')}/.well-known/oauth-authorization-server").json()
    r = mcp_http.post(meta["token_endpoint"], auth=(mcp_id, mcp_secret), data={
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": id_jag, "scope": scope,
    })
    show("3 redeem", r)
    access = r.json()["access_token"]
    print(f"[3] Access token from MCP server, scope={r.json()['scope']}, expires_in={r.json()['expires_in']}")

    headers = {"Authorization": f"Bearer {access}", "Accept": "application/json, text/event-stream"}
    mcp_url = f"{issuer.rstrip('/')}/mcp"
    r = mcp_http.post(mcp_url, headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "xaa-test", "version": "1"}}})
    show("4 initialize", r)
    r = mcp_http.post(mcp_url, headers=headers, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    show("4 tools/list", r)
    data = next(json.loads(line[5:]) for line in r.text.splitlines() if line.startswith("data:"))
    names = [t["name"] for t in data["result"]["tools"]]
    print(f"[4] /mcp OK, {len(names)} tools: {', '.join(names[:6])}...")


if __name__ == "__main__":
    main()
