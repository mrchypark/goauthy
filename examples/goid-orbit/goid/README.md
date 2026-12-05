# GOID branding example

GOID is a branded GoAuthy server. It is not a fork and it does not add a new
authentication binary. The GOID and ORBIT fixture uses the existing GoAuthy
OIDC server and applies GOID branding to the OIDC login flow.

`branding.example.json` is a payload for the global-branding API. Its
`client_id` is `goauthy`, which is required by that API. The payload uses only
the current `branding.Theme` fields.

Keep the default GoAuthy account and management login neutral. Apply GOID
branding only to the client OIDC login that continues to ORBIT. The fixture
uses `ORBIT` as that OIDC client.

The violet shield logo is an original SVG. `../assets/goid-logo.png` is its
PNG export.

From the repository root, run the example browser flow with:

```sh
go test ./cmd/goauthy -run '^TestGOIDFederationBrowser$' -count=1 -timeout=5m -v
```

Set `GOAUTHY_GOID_PREVIEW=1` to keep the two services running for two hours.
Set `GOAUTHY_GOID_VISIBLE=1` to use a visible browser window.
