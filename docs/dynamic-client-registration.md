# OAuth dynamic client registration

GoAuthy advertises `registration_endpoint` in OIDC discovery only when registration is enabled. Choose one mode.

- Set `GOAUTHY_DCR_REGISTRATION_TOKEN_FILE` to a mounted file for registration with an initial bearer token.
- Set `GOAUTHY_DCR_ANONYMOUS=true` only if clients must register without credentials. This opens registration to anyone who can reach the endpoint. GoAuthy limits anonymous registrations by peer IP. Configure trusted proxies carefully.

Use the same settings on all replicas. Set `GOAUTHY_DCR_ALLOWED_SCOPES` to a space-separated list of permitted scopes. The default requested scope is `openid`. Enable `GOAUTHY_RFC8252_LOOPBACK_REDIRECTS` only when native clients require loopback redirects.

## Public client example

Read `registration_endpoint` from the trusted issuer's `/.well-known/openid-configuration`. Send the following JSON in a POST request to that endpoint with `Content-Type: application/json`. In token mode, add the initial bearer token.

```json
{
  "client_name": "Example application",
  "redirect_uris": ["https://app.example.org/oauth/callback"],
  "token_endpoint_auth_method": "none",
  "scope": "openid profile email"
}
```

A successful response returns HTTP 201 and a client ID. Store the registration access token privately. Use S256 PKCE for authorization. Registration does not grant user access.

For [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591#section-2) code clients, omitted grant and response types default to `authorization_code` and `code`. Without the optional `Idempotency-Key` header, each POST is independent. To retry a request, supply the same unique key and metadata from the first attempt.
