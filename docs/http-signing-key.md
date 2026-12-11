# Set up the token signing key

You need this page for [SSO sign-in](http-sso.md) and for
[Okta Cross App Access](http-okta-xaa.md). You do not need it if all tokens
come from a [gateway or token service](http-external-tokens.md). In that case
the server signs no tokens and writes no key file.

## What the key does

When a user signs in, the server issues its own access token and signs it with
a private key. On each later request, the server checks the signature. The
signature proves that the server issued the token and that no one changed it.
Without it, a client could write its own token and claim any user or scope.

The key belongs to your server only. You create it. No one else, including
Rubrik and your identity provider, has it or needs it.

> **Warning:** anyone who can read the key file can make valid tokens for your
> server, for any user and any scope. Keep it in a secret store, not in a
> shared folder or an image.

## Choose how to supply the key

| Setup | What to do |
|-------|------------|
| Local test on a loopback address (`--host 127.0.0.1`) | Nothing. The server creates `xaa-signing-key.pem` in its config folder on first start and uses it after that. |
| Any server that other hosts reach, more than one replica, or a container platform | Required: create the key once, keep it in your secret store, and give it to every replica with `RUBRIK_MCP_SIGNING_KEY_FILE`. Follow the steps below. |

## Steps for a shared key

1. Create the key:

   ```bash
   openssl ecparam -name prime256v1 -genkey -noout \
     | openssl pkcs8 -topk8 -nocrypt -out signing-key.pem
   chmod 600 signing-key.pem
   ```

   *This does:* makes one EC P-256 private key. *Why:* the server signs its
   tokens with ES256, which needs a P-256 key. The server refuses other key
   types.

2. Put the key in your secret store. For Kubernetes:

   ```bash
   kubectl create secret generic rubrik-mcp-signing-key --from-file=signing-key.pem
   ```

3. Mount the secret into every replica, and set `RUBRIK_MCP_SIGNING_KEY_FILE`
   to the path of the mounted file.

   For Kubernetes, set the volume's `defaultMode` to `0400`, or to `0440` with
   `fsGroup` if the container does not run as the file's owner.

   *This does:* every replica signs and checks tokens with the same key.
   *Why:* if each replica uses its own key, a token from one replica fails on
   the next one, and users see random sign-in errors behind the load balancer.

> **Note:** the server refuses to start if other users can read the key file,
> or if its group can write it. With `RUBRIK_MCP_SIGNING_KEY_FILE` set, the
> server never creates the key. A missing file stops the server with an error.

4. To change the key, replace the secret, and restart all replicas.

   *This does:* makes all current tokens invalid. Clients get new tokens on
   their next request.

The config folder also holds `xaa-clients.json`, the list of AI clients that you
register. It stores client secrets as hashes. Keep it on persistent storage too.
