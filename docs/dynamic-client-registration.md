# OAuth dynamic client registration

GoAuthy advertises `registration_endpoint` in OIDC discovery only when registration is enabled. Choose one mode.

- Set `GOAUTHY_DCR_REGISTRATION_TOKEN_FILE` to a mounted file for registration with an initial bearer token.
- Set `GOAUTHY_DCR_ANONYMOUS=true` only if clients must register without credentials. This opens registration to anyone who can reach the endpoint. GoAuthy limits anonymous registrations by peer IP. Configure trusted proxies carefully.

Use the same settings on all replicas. Set `GOAUTHY_DCR_ALLOWED_SCOPES` to a space-separated list of permitted scopes. Set `GOAUTHY_DCR_DEFAULT_SCOPES` to a subset of that list (default `openid`). The server assigns scopes. Omit `scope` from registration requests. Enable `GOAUTHY_RFC8252_LOOPBACK_REDIRECTS` only when native clients require loopback redirects.

## Anonymous registration limits

- `GOAUTHY_DCR_RATE_LIMIT_SECONDS=60` allows one new registration per peer IP per minute across replicas. Clients behind a shared address share that limit.
- `GOAUTHY_DCR_ANONYMOUS_CLEANUP_MINUTES=60` makes never-used clients eligible for deletion after one hour.
- `GOAUTHY_DCR_ANONYMOUS_INACTIVE_DAYS=0` keeps previously used clients by default. Set it to `30` to delete clients after 30 days of inactivity.

Cleanup runs at startup and hourly. Each pass processes up to `GOAUTHY_DCR_ANONYMOUS_CLEANUP_LIMIT` clients (default 100).

## Public client example

Read `registration_endpoint` from the trusted issuer's `/.well-known/openid-configuration`. Send the following JSON in a POST request to that endpoint with `Content-Type: application/json`. In token mode, add the initial bearer token.

```json
{
  "client_name": "Example application",
  "redirect_uris": ["https://app.example.org/oauth/callback"],
  "token_endpoint_auth_method": "none"
}
```

A successful response returns HTTP 201 and a client ID. Store the registration access token privately. Use S256 PKCE for authorization. Registration does not grant user access.

For [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591#section-2) code clients, omitted grant and response types default to `authorization_code` and `code`. Without the optional `Idempotency-Key` header, each POST is independent. To retry a request, supply the same unique key and metadata from the first attempt.
