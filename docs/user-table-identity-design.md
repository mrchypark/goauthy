# User-table identity design

## Administrator table

GoAuthy creates the reserved **Admin** table (`_admin`) when it initializes or upgrades the database. This table represents the global `identity_users` namespace. It includes existing global accounts, including accounts without administrator roles. The same global account and policy settings apply, and access to the administration console still requires an administrator role. Bootstrap provisions the configured initial global user and OIDC client against this namespace.

Existing user-authenticating managed clients migrate to `_admin`. The bootstrap client, dynamic clients, and client metadata documents use the Admin namespace. Machine-only managed clients have no user-table binding.

## Service tables and client bindings

A service table has its own accounts, credentials, providers, registration rules, and direct sign-in sessions. An administrator must enable OIDC on the table before selecting it for a managed client. Enabling OIDC only makes the table eligible for selection.

A service-table binding supports authorization code with PKCE, refresh, device authorization, password, and same-table token exchange. Client credentials remain a machine flow with no user account. A table or client can require MFA; password grants cannot satisfy that requirement. Required groups and group prefixes refer to the selected table. An operator must first move any bound clients before turning off OIDC on their table.

## Authorization and claims

1. GoAuthy reads the client's binding when it accepts the authorization request. The pending transaction keeps this source for login and consent.
2. The login flow accepts only an account from the selected namespace. A service-table flow can only reuse that table's browser session.
3. On completion, GoAuthy records a separate OIDC session with the client, table, and account. GoAuthy issues tokens from this recorded source.
4. Changing a managed client's table binding creates a new client generation. Pending authorizations retain their selected source and must match the current client binding at completion. They are not permanently invalidated if an administrator changes the binding away and then back before completion. Existing codes, access tokens, and refresh tokens from that client stop working. GoAuthy revokes only that client's prior service-table OIDC sessions and queues their back-channel logout. It does not revoke global browser sessions or sessions belonging to other clients.

The issuer is shared. Admin subjects retain their existing values. Service-table subjects use the reserved form `ut:<table-id>:<account-id>`. Account identifiers are unique inside their source, so the same email address or username in two tables can refer to different accounts.

Table-local claims include `email` and `email_verified` with the `email` scope for an email table, or `preferred_username` with the `profile` scope for a username table. Roles and groups come from the selected table and use the existing scope and claims policy. A service role named `admin` does not grant access to GoAuthy administration. Global roles and groups are never imported by matching an email, account ID, or role name. Custom fields require an explicit supported claims mapping.

## Session lifecycle

A service-table OIDC session records the digest of the direct table session that authenticated it. It expires with that direct session. Token and refresh operations require that recorded direct session to remain active. A table-session or account revocation must revoke the matching OIDC sessions in the same database transaction. The OAuth helper supports all source sessions, one source session, or all except the current source session during a password change. It queues back-channel logout and invalidates authorization codes, access tokens, refresh tokens, and token requests in that transaction. Sessions created before this link existed are revoked during migration.

Services that validate a signed JWT offline cannot observe server-side revocation until they process back-channel logout or the token expires. Services requiring immediate revocation must check token or session status online.

See [User tables](user-tables.md) for the operator setup.

## MFA assurance

A table can require MFA with `force_mfa`. A client can add the same requirement. WebAuthn evidence must include user verification and is bound to the table, account, direct session, client, purpose, definition revision, and factor epoch. A passkey registration or a primary login method string is not MFA evidence.

Fresh evidence lasts five minutes. An OIDC session captures the exact proof and its original authentication time. Successful MFA does not reduce the normal source-session lifetime to five minutes. Refresh and SSO do not renew the authentication time or extend the original session expiry. Factor changes and local MFA reset advance the factor epoch and invalidate previous assurance.

`trusted_mfa_provider_ids` is an explicit subset of `provider_ids`. Upstream MFA requires the provider's validated assertion and configured MFA claim; merely enabling a provider does not trust it for MFA. A trusted MFA assertion must include a fresh signed `auth_time`; a newly issued token cannot renew an older authentication event. MFA provider buttons request upstream reauthentication. Registry provider changes are checked against their runtime version. Static provider configuration is fixed for each process. When replacing static claim mappings, revoke existing sessions or update the table trust policy to withdraw earlier assertions.

Administrator local MFA reset revokes sessions and opens a 15-minute, one-use enrollment recovery window after primary reauthentication. It does not assert successful MFA or reset factors at an external identity provider.

## Device approval and token exchange

Device approval creates the table OIDC session in the same transaction as the approval. Polling consumes the captured SID rather than finding a newer factor proof. Approval therefore survives the five-minute freshness window while retaining the original session expiry, proof, and authentication time. Revocation or a new factor epoch invalidates that captured session.

A same-table token exchange creates a target-client OIDC session. Its evidence keeps the source's authentication time, factor epoch, and expiry. It cannot import an account from another table. Exchanged tokens retain private, non-bearer references to the source and actor token records. Online acceptance checks those dependencies, including nested delegation, so revoking a source or actor invalidates its descendants. These references are excluded from public token claims.

A direct login to a table with forced MFA initially creates a pending session. It can complete enrollment, reauthentication, and step-up, or sign out. Ordinary profile and bearer APIs require the captured direct-session MFA proof. The setup page hides profile fields, password changes, and session administration until MFA succeeds.
