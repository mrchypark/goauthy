# User-table identity design

## Administrator table

GoAuthy creates the reserved **Admin** table (`_admin`) when it initializes or upgrades the database. This table represents the global `identity_users` namespace. It includes existing global accounts, including accounts without administrator roles. The same global account and policy settings apply, and access to the administration console still requires an administrator role. Bootstrap provisions the configured initial global user and OIDC client against this namespace.

Existing user-authenticating managed clients migrate to `_admin`. The bootstrap client, dynamic clients, and client metadata documents use the Admin namespace. Machine-only managed clients have no user-table binding.

## Service tables and client bindings

A service table has its own accounts, credentials, providers, registration rules, and direct sign-in sessions. An administrator must enable OIDC on the table before selecting it for a managed client. Enabling OIDC only makes the table eligible for selection.

A service-table binding supports the authorization-code flow with PKCE and can coexist with refresh or client credentials. The Admin namespace supports the existing authentication flows. GoAuthy rejects service-table bindings with forced MFA, administrator group restrictions, or unsupported user grants. An operator must first move any bound clients before turning off OIDC on their table.

## Authorization and claims

1. GoAuthy reads the client's binding when it accepts the authorization request. The pending transaction keeps this source for login and consent.
2. The login flow accepts only an account from the selected namespace. A service-table flow can only reuse that table's browser session.
3. On completion, GoAuthy records a separate OIDC session with the client, table, and account. GoAuthy issues tokens from this recorded source.
4. Changing a managed client's table binding creates a new client generation. Pending authorizations retain their selected source and must match the current client binding at completion. They are not permanently invalidated if an administrator changes the binding away and then back before completion. Existing codes, access tokens, and refresh tokens from that client stop working. GoAuthy revokes only that client's prior service-table OIDC sessions and queues their back-channel logout. It does not revoke global browser sessions or sessions belonging to other clients.

The issuer is shared. Admin subjects retain their existing values. Service-table subjects use the reserved form `ut:<table-id>:<account-id>`. Account identifiers are unique inside their source, so the same email address or username in two tables can refer to different accounts.

Table-local claims include `email` and `email_verified` with the `email` scope for an email table, or `preferred_username` with the `profile` scope for a username table. Custom fields and global roles or groups are outside the service-table claim set.

## Session lifecycle

A service-table OIDC session records the digest of the direct table session that authenticated it. It expires with that direct session. Token and refresh operations require that recorded direct session to remain active. A table-session or account revocation must revoke the matching OIDC sessions in the same database transaction. The OAuth helper supports all source sessions, one source session, or all except the current source session during a password change. It queues back-channel logout and invalidates authorization codes, access tokens, refresh tokens, and token requests in that transaction. Sessions created before this link existed are revoked during migration.

Services that validate a signed JWT offline cannot observe server-side revocation until they process back-channel logout or the token expires. Services requiring immediate revocation must check token or session status online.

See [User tables](user-tables.md) for the operator setup.
