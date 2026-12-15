# Dedicated OAuth service accounts

Use a dedicated account for a confidential worker that calls one resource
server. No external policy engine, queue or workflow product is required.
The flag is a local administration option. The token and introspection
requests use standard OAuth fields.

## Register a worker

Send an authenticated POST to `/auth/v1/clients` with the following JSON.
Replace the example audience with the HTTPS identifier of the resource
server. Configure scopes for the intended API under its own policy.

```json
{
  "id": "document-worker",
  "service_account": true,
  "confidential": true,
  "enabled_flows": ["client_credentials"],
  "redirect_uris": [],
  "scopes": ["goauthy.read"],
  "default_scopes": ["goauthy.read"],
  "audience": ["https://documents.example.org"],
  "default_aud": ["https://documents.example.org"]
}
```

Use the managed secret endpoint or admin console to provision the worker.
Store the secret outside the queue. Rotate it through the existing client
API. Omit `service_account` on PUT. An administrator cannot convert an
existing client to or from this type. User tables, interactive login, MFA,
refresh and exchange grants are unavailable. Deleted managed IDs stay
reserved. To change the service identity, use a new ID and register it
again with the resource server.

## Issue and verify

1. Authenticate the worker with HTTP Basic over TLS at `POST /oidc/token`.
   Use form encoding and `grant_type=client_credentials`. Request only
   the scopes required for the operation. The access token has one resource
   audience. The JWT identifies the caller in `azp`. No refresh token is issued.
2. At the resource server, use separate client credentials to POST the
   access token to the configured issuer's `/oidc/introspect` over TLS.
   Pin the issuer and endpoint in trusted configuration. Never select an
   endpoint from an unverified token. The token type hint is advisory.
3. Require an active response, the registered client ID, exactly the
   configured audience and a future expiration. Check scope when required.
   Reject missing fields, timeouts and unexpected responses. Do not infer
   a human identity from the service subject.
4. For delegated work, register the user's authorization separately. Store
   only an opaque reference in the queue. Bind it to the service registration,
   organization, permitted resources, actions and expiry. Check both the
   reference and service token on each use. Recheck before sensitive effects.
   Do not cache successful decisions. Invalidate references when the service
   registration is removed. Never log credentials, tokens or references.

A resource server cannot infer the grant type from RFC 7662 fields alone.
Only enroll clients whose issuer guarantees an exclusive issuance path,
access tokens only and no ID reuse. Enforce those rules for the full lifetime
of every registration, including issuer restores. Other issuers can use the
same interface if they meet this contract. Mixed clients are ineligible.
Service introspection does not establish the current status of the original
user at an external identity provider. A bearer token does not prove key
possession. The delegation API is an application contract, not an OAuth
token exchange or a new OAuth grant.

See [RFC 6749 §4.4](https://www.rfc-editor.org/rfc/rfc6749#section-4.4),
[RFC 7662 §2](https://www.rfc-editor.org/rfc/rfc7662#section-2) and
[RFC 9700 §4.15](https://www.rfc-editor.org/rfc/rfc9700#section-4.15).
