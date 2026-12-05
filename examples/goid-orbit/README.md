# GOID and ORBIT example

The browser test starts two HTTPS GoAuthy services with separate databases,
issuer hostnames, signing keys and browser cookies. GOID issues real OIDC
codes and signed ID tokens. ORBIT exchanges the code with S256 PKCE, verifies
GOID's JWKS, creates a linked local account, then finishes the product's OIDC request at
`/app/callback`. The product verifies ORBIT's signed ID token, creates its own
session and returns to the original `/app/projects` page. `/account/login` and
`/account` remain GoAuthy account-management entry points, not product callbacks.
The test also removes only the product cookie to prove an existing GoAuthy SSO
session does not itself authenticate the product, then verifies SSO returns to
`/app/projects` again.
The same `examples/goid-orbit/orbit/product` handler is available as the standalone `examples/goid-orbit/orbit` service.
The browser creates and completes a real task and checks its JSON persistence.
It also captures the unthemed GoAuthy management login separately from branded
service sign-in.

The logos are synthetic test assets. All accounts and client secrets are disposable.

From the repository root:

```sh
GOAUTHY_GOID_CAPTURE_DIR="$PWD/output/playwright/goid-federation" \
  go test ./cmd/goauthy -run '^TestGOIDFederationBrowser$' -count=1 -timeout=5m -v
```

Set `GOAUTHY_E2E_CHROME_BIN` if Chrome is outside the default locations.
`GOAUTHY_GOID_PREVIEW=1` keeps both services alive for two hours after the checks;
use a test timeout longer than two hours. `GOAUTHY_GOID_VISIBLE=1` uses a visible
disposable Chrome window. The fixture certificate is trusted only by its HTTP
client and pinned test browser. It does not modify system or user-browser trust.

## Layout

- `goid/`: GOID branding settings for the existing GoAuthy server.
- `orbit/`: independently runnable ORBIT product command.
- `orbit/product/`: the example product handler and its focused tests.
- `assets/`: shared synthetic GOID and ORBIT logos.

The end-to-end regression remains in `cmd/goauthy/goid_federation_browser_test.go`
so it can exercise the server's actual federation resolver and route wiring.
It imports the example product; the production GoAuthy server does not.

See [GOID setup](goid/README.md) and [ORBIT startup](orbit/README.md).
