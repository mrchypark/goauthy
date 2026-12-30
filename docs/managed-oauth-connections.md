# Managed OAuth connections

## Goal and authority

A consumer asks GoAuthy for a usable access token. GoAuthy owns provider
authorization, encrypted storage, refresh, rotation and revocation checks.
The consumer owns authentication to GoAuthy and the business operation. The
issuer, the external provider and the resource server can all be independent.
No provider refresh token, client secret or owner browser cookie crosses the
credential delivery boundary.

A connection identifies an external account. A use grant authorizes a named
consumer to use that connection for a limited time. Token rotation preserves
the connection generation and advances the credential version. Reconnection
changes the generation and requires new consent. Expiry and revocation always
take precedence over availability. Refresh never extends consent.

## Rollout order

1. **Provider policy.** Add validated authorization parameters to managed
   OAuth providers. Support explicit offline access and consent parameters
   alongside existing scopes. Protect protocol fields including client ID,
   redirect URI, scopes, state and PKCE. Never infer consent from a hostname.
   A provider can omit or rotate its refresh token. Reauthorize existing
   connections when no usable refresh token was issued.
2. **Demand-driven delivery.** Keep the existing credential POST. Return a
   valid credential directly. When expiry is near, refresh only for a grant
   with explicit refresh permission and an eligible provider policy. Use a
   replicated versioned claim per connection. Keep network calls outside
   transactions. Concurrent callers reread the result with bounded waits.
   Check current owner, consumer, resource, generation, provider revision,
   grant, authorization and token version again before delivery. Never retry
   an ambiguous exchange. Surface recovery state to the owner. Leave API key
   delivery unchanged. Manual refresh remains available. Defer proactive
   scheduling until a workload requires it.
3. **Owner controls.** Show refresh availability, permission, expiry and
   upcoming consent deadlines on the account page. Require explicit owner
   confirmation and current revisions for changes or extension. Keep the
   existing 30-day maximum from the time of consent. No silent renewal.
4. **Management API.** Provide an owner-scoped overview, connection creation,
   OAuth start and grant creation, revision-checked edits and revocation.
   Verify human tokens, resource, scope and configured management clients.
   Use a short-lived one-time browser ticket bound to the same owner and a
   registered return URI. Reuse the native browser session, provider callback
   and PKCE flow. Do not grant delivery rights to an editor.
5. **Unattended use.** Require separate owner opt-in for an eligible
   confidential client. A client-credentials access token authorizes only
   that client's explicitly delegated delivery with the correct audience and
   scope. Resolve the owner from the grant. No caller-supplied owner, implicit
   impersonation, delegation to management endpoints or automatic conversion
   of existing grants. Maintain isolation between owner namespaces.
6. **Consumer migration.** Add an opt-in service mode to Galpi. In that mode
   acquire short-lived service tokens and request credentials directly.
   Retain the user flow for deployments that still require it. Exercise the
   service mode on local kiri with no user seed, renewal sidecar or token PVC.
   Remove the sidecar from the migrated deployment only after a new explicit
   grant is issued and the consumer can read and write. Production cutover
   requires separate operator action.

## Verification

Use synthetic identities and a local OAuth fixture. Cover allowed and
forbidden provider options, missing refresh credentials, consent expiry,
revocation, disabled consumers, cross-owner checks, concurrent refresh,
rotation, uncertain exchange and version conflicts. Check browser layout,
owner changes and the HTTP contract with the consumer. Run three GoAuthy
replicas on local kiri Kubernetes with no persistent node volumes. Record
the number of upstream refreshes, successful deliveries and behavior after
pod replacement. A single-node cluster cannot establish node fault tolerance.
Live provider consent and production credentials stay outside this test.

## Provider settings

Use the **OAuth 2.0 policy (JSON)** field under the managed provider or send the
following field with its complete create or update document. Paste only the
inner object into the field.

```json
{
  "oauth2": {
    "authorization_params": {"access_type": "offline", "prompt": "consent"},
    "refresh": {"enabled": true, "strategy": "on_demand", "refresh_before": "5m"}
  }
}
```

Choose the parameters supported by the provider. For a provider that uses
`offline_access`, include it in the existing scope list. The authorization
parameter allowlist accepts `access_type` (`offline` or `online`) and `prompt`
(`consent`, `select_account` or `login`). These apply to the external connection
authorization request. Login federation has its own settings. Configure the
identity endpoint and subject field for account verification.

Omitting the refresh policy retains manual refresh. Set `enabled` to false to
disable refresh. For `on_demand`, the default window is five minutes and the
allowed range is zero to one hour. Choose a window shorter than the expected
access token lifetime. The provider must issue an access token with a known
expiry for delivery. `refresh_token_expires_in` in seconds sets the optional
refresh deadline. An absent replacement refresh token retains the existing one.

Changing the provider revision invalidates the previous grant binding.
Review and issue a fresh grant after changing settings. Check the account
OAuth status for `has_refresh_token`, `refresh_available`, `refresh_strategy`,
`token_expires_at_unix_ms` and `refresh_expires_at_unix_ms`. Availability
describes local eligibility. The provider can still refuse the exchange.

## Management and consent

Configure the allowed HTTPS resource in `GOAUTHY_BOOTSTRAP_ALLOWED_RESOURCES`
and select it with `GOAUTHY_CONNECTIONS_RESOURCE`. A separate management
application needs `GOAUTHY_CONNECTION_MANAGEMENT_CLIENT_ID`. Set
`GOAUTHY_CONNECTION_MANAGEMENT_RETURN_URI` to its exact HTTPS browser return
URL without a query or fragment. Leaving out the client ID disables the bearer
management adapter.

The management base path is `/auth/v1/connection-management`. The overview
uses `goauthy.connections.read`. Writes use `goauthy.connections.write`.
Supply the owner's bearer token with the configured resource audience.
Use the following routes relative to the base path.

| Method | Path | Result |
| --- | --- | --- |
| GET | `/overview` | Owner connections, public account metadata and grants |
| POST | `/connections/{collection}` | Create a named connection |
| PUT | `/connections/{collection}/{connection}` | Rename with a current revision |
| POST | `/connections/{collection}/{connection}/oauth2/start` | Get a one-use browser URL |
| POST | `/connections/{collection}/{connection}/grants` | Grant access to the reviewed credential version |
| PUT, DELETE | `/connections/{collection}/{connection}/grants/{grant}` | Edit active consent or revoke it |

For browser authorization, supply `provider_id` and a random `return_state`
of 32–128 URL-safe characters. The client must check the returned state and
reread connection status. The one-time ticket lasts five minutes. Only a
browser session for the owner can consume it. For an uncertain exchange,
send the reviewed `reconnect_version` to start explicit recovery.

The native account UI uses session and CSRF checks. PUT and DELETE require a
strong quoted `If-Match` revision. PUT takes `credential_version`, `purpose`,
`expires_at_unix_ms`, `allow_refresh` and optional `allow_workload` (defaults to
false). The account page warns within seven days of consent expiry. A revoked
or expired grant requires new consent. A reconnect changes the generation.
Update the consumer's pinned grant, generation and account after reviewing it.

## Service credentials

1. Register a confidential service account with only `client_credentials`,
   scope `goauthy.connections.use` and the connections resource as its sole
   audience and default audience.
2. Have the owner select that client for an OAuth `credential_delivery` grant.
   Review its account, scopes and credential version. Select unattended use
   (`allow_workload`) and separately choose whether to allow refresh.
3. Use HTTP Basic client authentication at `POST /oidc/token`. Request
   `grant_type=client_credentials`, `scope=goauthy.connections.use` and the
   configured `resource`. Obtain a new service access token before expiry.
4. Send a bodyless POST to
   `/auth/v1/connection-grants/{grant_id}/credential` with that Bearer token.
   Validate the returned account, provider, scopes, generation and expiry.
   Discard the credential after use. Never log this response.

The service grant does not authorize browsing, management, proxy calls or a
manual refresh. A failed or ambiguous exchange stops automatic retries. An
owner must reconnect if the provider credential becomes uncertain. Removing
access prevents new deliveries, but a token already delivered can remain valid
until its provider expires or revokes it.

## Local evidence

Run `sh scripts/test-managed-oauth-kiri.sh` with a running local kiri cluster,
BuildKit, Helm, kustomize and the repository's HA prerequisites. The kiri
preflight requires `fs.inotify.max_user_instances` of at least 256. This run
temporarily raised the local limit from 128 to 512 and restored it afterwards.
The test script checks the limit without changing it. Optionally set
`GOAUTHY_E2E_GALPI_DIR` to a local Galpi checkout with the workload test.
The runner builds a temporary S3-enabled test image with a synthetic managed
provider and a fixed test client. Never publish this image. The local test
uses a verified TLS provider fixture, Kubernetes port forwarding and the
managed guard profile with VersityGW and before-ack publication.

The three-replica run delivered version 2 to six simultaneous callers after
one provider exchange. After replacing one pod, all three replicas delivered
version 2 with the original connection generation. The optional Galpi test
used a local TLS proxy to the forwarded issuer and a simulated Drive transport
for a Drive SDK upload and download. This test covers one Kubernetes node.
It does not establish live provider consent, physical node failure tolerance
or production gateway routing.
