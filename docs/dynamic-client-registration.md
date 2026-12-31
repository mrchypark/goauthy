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

## MCP resources with global accounts

**Existing Connections deployments** — Keep `GOAUTHY_BOOTSTRAP_ALLOWED_RESOURCES` and `GOAUTHY_CONNECTIONS_RESOURCE` unchanged. If a previous rollout failed with a bootstrap revision conflict, restore the original pinned values first. Keep the database and the policy row intact.

Use `GOAUTHY_DYNAMIC_CLIENT_RESOURCES` to declare additional HTTPS identifiers for DCR browser flows and CIMD. This list extends the set of URLs that administrators can select. It does not grant access by itself. Keep every URL unique across both lists. Existing deployments can leave this variable unset.

For example, if the bootstrap list already contains `https://gw.example.com`, add the following settings to permit both the root and the MCP endpoint for DCR. Preserve any other DCR resources you still need.

```sh
GOAUTHY_DYNAMIC_CLIENT_RESOURCES='["https://gw.example.com/mcp"]'
GOAUTHY_DCR_ALLOWED_RESOURCES='["https://gw.example.com","https://gw.example.com/mcp"]'
```

If neither URL is in the bootstrap list, include both in `GOAUTHY_DYNAMIC_CLIENT_RESOURCES`. If both are already there, omit the additional list. Configure all replicas alike. Upgrade the binaries before adding the new settings. Remove the new URLs from DCR, table mappings and CIMD before rolling back to an older binary.

Each explicit DCR or CIMD list must contain only URLs in the combined set. To map a new dynamic resource to a service table, include it in `GOAUTHY_DCR_ALLOWED_RESOURCES` and `GOAUTHY_DCR_RESOURCE_USER_TABLES`. Additional resources do not expand bootstrap, managed, device, client credentials or token exchange audiences.

Publish `https://gw.example.com/mcp` as the resource at `/.well-known/oauth-protected-resource/mcp`. Preserve that path at the gateway. With these settings, the JWT audience array includes the client ID and the requested resource. Requesting the MCP resource does not add the gateway root. A code or refresh token bound to the MCP resource cannot switch to the gateway root during token exchange.

Leave `GOAUTHY_DCR_USER_TABLE_ID` and `GOAUTHY_DCR_RESOURCE_USER_TABLES` unset to use the global `_admin` namespace. The administrator role does not change the registered application callback. No new account table or administrator role is required.

Use the exact resource identifier from the MCP server's protected resource metadata. Omit `audience` from anonymous registration. Send one `resource` on the authorization request with S256 PKCE. Code exchange and refresh may repeat that same resource. They cannot add or change it.

The explicit list limits DCR resource requests and accepted registration audiences. Existing and new authorization code clients with no registered audiences inherit these defaults, including clients with refresh tokens. Explicit client audiences are never expanded. Clients with other grant types do not inherit defaults. Review resource permissions before enabling this for anonymous clients.

An explicit `[]` disables DCR resource selection without disabling registration. If the variable is unset, the resource-to-table mappings below continue to provide browser audience defaults. When the list is set, a table mapping alone cannot add an audience.

## Client ID Metadata Documents for MCP

CIMD is off by default. You can enable it alongside DCR. The OAuth and OpenID discovery documents advertise the same scopes and issuer identification support. They advertise `client_id_metadata_document_supported` only when the CIMD resolver is enabled. The `registration_endpoint` depends only on DCR configuration.

For a public client that uses an HTTPS metadata URL as its client ID, configure every replica with the same policy. Keep existing bootstrap resources and DCR settings. This example assumes the MCP URL is absent from the bootstrap list. If you already declared it in the DCR example, reuse that setting.

```sh
GOAUTHY_DYNAMIC_CLIENT_RESOURCES='["https://gw.example.com/mcp"]'
GOAUTHY_CIMD_ENABLED=true
GOAUTHY_CIMD_ALLOWED_RESOURCES='["https://gw.example.com/mcp"]'
GOAUTHY_CIMD_ALLOWED_SCOPES='openid profile email goauthy.read offline_access'
```

- Each configured resource must be a unique HTTPS URL in the combined set. A document without `allowed_resources` can use the configured list. A document with its own list can use only the intersection. An explicit empty list denies all resource indicators. With no server list, the existing document policy applies. Leave the unvalidated-resource override disabled.
- The example lists every supported CIMD scope. Choose the smallest set necessary. A document without `scope` inherits the configured list of permitted scopes. The client still requests scopes at authorization. Without a scope setting, GoAuthy allows only explicitly declared `openid` and `goauthy.read`.
- Use an authorization code with PKCE S256 and a same-origin HTTPS redirect URI. GoAuthy validates optional HTTPS `client_uri` and `logo_uri` values without fetching or displaying them. The document must use a public client with no token endpoint authentication.
- To enable refresh, include `refresh_token` alongside `authorization_code` in the document and enable `offline_access` in the server policy. The authorization must grant `offline_access`. Store the new refresh token after each rotation.
- A token request can omit `resource` or repeat the authorized value. It cannot change the target. GoAuthy uses the stored grant snapshot and current server limits at redemption, even after the metadata cache expires. It does not fetch remote documents at the token endpoint.

## Browser login for dynamically registered clients

Set the same routing policy on every authorization server replica. For example, use these environment variables to send default logins to the users table and Grant logins to the members table.

```sh
GOAUTHY_BOOTSTRAP_ALLOWED_RESOURCES='["https://api.example.com/grant"]'
GOAUTHY_DCR_USER_TABLE_ID=users
GOAUTHY_DCR_RESOURCE_USER_TABLES='{"https://api.example.com/grant":"members"}'
```

Keep existing entries in the resource allowlist. Enable OIDC on each selected table and configure its login providers separately. The authorization request's validated resource URI must match a mapping exactly. A mapped resource takes precedence over the default. If only the map is configured, missing or unmapped resources fail closed. With both settings unset, the existing global login remains in effect. Explicit `_admin` targets, duplicate keys and resources outside the allowlist are invalid.

The server applies the policy to new browser authorizations for existing and new DCR clients. Registration metadata cannot choose a table. The resource selects a login path and does not grant access. DCR clients still require interactive login. Changing the policy does not revoke existing grants or sessions. Revoke them separately when retiring a binding.
