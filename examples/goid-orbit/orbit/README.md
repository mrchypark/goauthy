# ORBIT example product

ORBIT is a small project/task service. It has a product page, its own OIDC
client and session, task creation/completion, and a local JSON data file.
It uses GoAuthy for identity; GoAuthy's account and administrator pages are
separate from the product workspace.

The login flow is:

1. Open ORBIT `/app/projects` and select sign in.
2. ORBIT starts an OIDC authorization request with state, nonce and S256 PKCE.
3. GoAuthy authenticates the user, optionally through a configured provider
   such as GOID, and redirects to ORBIT's registered `/app/callback`.
4. ORBIT exchanges the code, verifies the ID token and creates its own session.
5. ORBIT returns to `/app/projects`, not `/account` or `/account/login`.

Register a GoAuthy client with the exact public callback
`https://orbit.example.test/app/callback` and `openid email profile` scopes.
Store its client secret in a regular owner-only file (`0600`).

```sh
go build -o /tmp/orbit ./examples/goid-orbit/orbit
/tmp/orbit -listen 127.0.0.1:59337 \
  -origin https://orbit.example.test \
  -issuer https://goid.example.test \
  -client-id orbit \
  -client-secret-file /path/to/orbit-client-secret \
  -data-file /path/to/orbit-data.json
```

The HTTPS example assumes a TLS reverse proxy. Direct TLS uses `-tls-cert` and
`-tls-key`. Loopback HTTP development is supported with an HTTP loopback
`-origin` and a matching registered callback. An additional issuer CA can be
provided with `-ca-file`; certificate verification remains enabled.

The executable is a local example product, not a multi-node production task
system. Task data belongs to each authenticated subject. Product sessions are independent of GoAuthy and other products.

The repository's GOID federation browser test mounts this same product handler
alongside a second GoAuthy instance. It verifies the complete provider chain,
return to the product page, independent sessions, and product task operations.
See [the fixture](../README.md).
