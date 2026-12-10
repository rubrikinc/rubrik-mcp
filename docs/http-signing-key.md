# Set up the token signing key

You need this page for [SSO sign-in](http-sso.md) and for
[Okta Cross App Access](http-okta-xaa.md). You do not need it if all tokens
come from a [gateway or token service](http-external-tokens.md).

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

## Steps

1. Create the key. Use one of these methods:

   - Start the server once. It creates `xaa-signing-key.pem` in its config
     folder with mode `0600`.
   - Create the key yourself:

     ```bash
     openssl ecparam -name prime256v1 -genkey -noout \
       | openssl pkcs8 -topk8 -nocrypt -out xaa-signing-key.pem
     chmod 600 xaa-signing-key.pem
     ```

   *This does:* makes one EC P-256 private key. *Why:* the server signs its
   tokens with ES256, which uses this type of key.

2. Put the key in your secret store. For Kubernetes:

   ```bash
   kubectl create secret generic rubrik-mcp-signing-key --from-file=xaa-signing-key.pem
   ```

3. Give the same key to every replica of the server, at
   `$RUBRIK_MCP_CONFIG_DIR/xaa-signing-key.pem`.

   *Why:* if each replica makes its own key, a token from one replica fails on
   the next one, and users see random sign-in errors behind the load balancer.
   If the folder is not persistent, each restart makes a new key, and all
   clients must sign in again.

4. To change the key, replace the file on all replicas and restart them.

   *This does:* makes all current tokens invalid. Clients get new tokens on
   their next request.

The config folder also holds `xaa-clients.json`, the list of AI clients that you
register. It stores client secrets as hashes. Keep it on persistent storage too.
