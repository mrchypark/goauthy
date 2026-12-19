# User tables

User tables provide separate account namespaces. GoAuthy creates the **Admin** table (`_admin`) automatically. It uses the existing global accounts and policies. Manage those accounts in the administrator console under **Operators** and **Service users**.

Service tables have their own passwords, API keys, passkeys, email OTP, and configured identity providers. They can provide direct sign-in and serve as the user source for a managed OIDC client. SaaS connection collections have a separate purpose. See [User-table identity design](user-table-identity-design.md) and [Auth collections](auth-collections.md).

## User table definition

An administrator creates a user table with one identifier mode and an ordered list of additional fields.

- `identifier` is `email` or `username`.
- Identifiers are trimmed and normalized to lowercase before uniqueness and login lookup.
- `auth_methods` accepts any combination of `password`, `api_key`, `passkey`, and `email_otp`.
- `email_otp` requires an email identifier, `GOAUTHY_EMAIL_OTP_ENABLED=true`, `GOAUTHY_PASSWORD_RECOVERY_ENABLED=true`, and SMTP configuration.
- `passkey` requires the server WebAuthn configuration. The user first signs in through another table login method or a configured provider to add a passkey on the account page.
- `provider_ids` selects up to 16 enabled login providers. Provider order controls the order of buttons on the table login and account pages.
- At least one local authentication method or provider is required.
- `registration_enabled` controls the public signup endpoint and signup page.
- `force_mfa` requires an additional verified factor. A client may also require MFA. Forced MFA requires an available passkey or explicitly trusted provider path. Trusted upstream MFA requires a configured claim mapping and a fresh signed `auth_time`. For an `amr` array, a mapping such as path `$.amr[*]` and value `mfa` checks the signed array elements.
- `trusted_mfa_provider_ids` explicitly trusts MFA assertions from selected `provider_ids`; it defaults to an empty list.
- `oidc_enabled` allows a managed OIDC client to select the table. The default for service tables is `false`.
- `fields` accepts `string`, `email`, `url`, `number`, `boolean`, `date`, and `select`.
- A field can be required and can define `max_length` or select `options`.
- Field names cannot reuse `identifier`, `password`, `password_confirmation`, `fields`, or `id`.
- Identifier or field-schema changes are rejected after the user table has users.
- A selected provider cannot be removed while an account in the table is linked to it. Name, registration, and local authentication-method changes remain available.

The authenticated browser-admin API is:

```text
GET    /auth/v1/user-tables
POST   /auth/v1/user-tables
GET    /auth/v1/user-tables/{collection_id}
GET    /auth/v1/user-tables/{collection_id}/users
GET    /auth/v1/user-table-providers
PUT    /auth/v1/user-tables/{collection_id}
DELETE /auth/v1/user-tables/{collection_id}
```

The administrator console manages user tables inside **Service users** at `/auth/v1/admin/users`. Each table has its own identifier, additional fields, registration policy, and authentication methods. A user table has no separate active state. Direct user-table pages remain available according to the table's registration policy, authentication methods, selected providers, and account state.

Rows that were already disabled before this release remain blocked. An authorized `PUT /auth/v1/user-tables/{collection_id}` request with the current `If-Match` revision and the deprecated member `"enabled": true` re-enables such a legacy row. The deprecated member is ignored by the current UI and API responses, and `"enabled": false` is rejected. New tables are always available.

`GET /auth/v1/user-table-providers` returns the enabled provider IDs, display names, and logo URLs available for selection.

The authenticated users endpoint returns up to 200 sanitized accounts for one user table. It never returns password hashes, API-key digests, sessions, or plaintext credentials. Select a table in **Service users** to view its accounts without mixing them with another table.

`PUT` and `DELETE` require `If-Match` with the returned strong `ETag` revision. Definitions are limited to 32 fields and the administrator API request-body limit.

Example user table creation:

```json
{
  "id": "members",
  "name": "Members",
  "identifier": "email",
  "registration_enabled": true,
  "auth_methods": ["password", "api_key"],
  "provider_ids": ["google", "github"],
  "fields": [
    {"name": "display_name", "label": "Display name", "type": "string", "required": true, "max_length": 64},
    {"name": "plan", "label": "Plan", "type": "select", "required": false, "options": ["basic", "pro"]}
  ]
}
```

## Bind a managed OIDC client

1. Edit the service table and select **Enable OIDC sign-in**.
2. Open **OAuth clients** and edit the client. Set **User table** to the service table.
3. Start a new authorization-code request with PKCE from that client. GoAuthy displays the selected table's sign-in page when authentication is needed.

To configure the same binding through the API, set `"oidc_enabled": true` on the table definition and send `"user_table_id": "members"` in the client configuration at `/auth/v1/clients`. Set `"user_table_id": "_admin"` to use global accounts. Existing managed clients keep their Admin binding until you change it. A binding change rotates the client generation and invalidates its previous tokens and OIDC sessions. Pending authorizations must match the current binding when they complete.

## Account administration

Administrators manage service-table accounts under **Service users** in the console, or through the API. These operations do not depend on the table registration policy.

    POST   /auth/v1/user-tables/{collection_id}/users
    GET    /auth/v1/user-tables/{collection_id}/users/{user_id}
    PUT    /auth/v1/user-tables/{collection_id}/users/{user_id}
    DELETE /auth/v1/user-tables/{collection_id}/users/{user_id}
    POST   /auth/v1/user-tables/{collection_id}/users/{user_id}/password
    GET    /auth/v1/user-tables/{collection_id}/users/{user_id}/sessions
    DELETE /auth/v1/user-tables/{collection_id}/users/{user_id}/sessions
    DELETE /auth/v1/user-tables/{collection_id}/users/{user_id}/sessions/{session_id}

Create accepts the identifier, an optional password, field values, the disabled state, and the email verification state. A password is accepted only when the table enables password authentication. Update keeps omitted members unchanged. When an email identifier changes, the new address is always unverified, even if the request also sets `email_verified`. An administrator can explicitly mark an unchanged address verified; this is a trusted assertion and does not send an ownership challenge. Operators must verify ownership before making that assertion.

Resetting a password replaces the credential without the previous password and revokes every table session for the account. Disabling or deleting an account also revokes its table sessions and its OIDC sessions, so issued tokens stop working and back-channel logout can notify relying parties.

Sessions are listed without bearer tokens. The returned id is the session digest, and revoking one or all sessions uses that id.

## Self-service password and sessions

A signed-in account can rotate its own password and manage its sessions with the table bearer token or the browser session.

    POST   /auth/v1/user-tables/{collection}/password
    GET    /auth/v1/user-tables/{collection}/sessions
    DELETE /auth/v1/user-tables/{collection}/sessions
    DELETE /auth/v1/user-tables/{collection}/sessions/{session_id}

An account with a password must supply the current password. An account without a local password must hold a fresh reauthentication proof, which is how a provider-only account gains a password. A password change keeps the current session and revokes the other sessions.

## Account API

Account creation, local login, public email-code requests, and passkey login start can begin before sign-in. Changing sign-in methods requires a current table session and a fresh authentication proof.

```text
GET  /auth/v1/user-tables/{collection}/config
POST /auth/v1/user-tables/{collection}/register
POST /auth/v1/user-tables/{collection}/register/email-otp/request
POST /auth/v1/user-tables/{collection}/login
POST /auth/v1/user-tables/{collection}/email-otp/request
POST /auth/v1/user-tables/{collection}/email/verify/request
POST /auth/v1/user-tables/{collection}/email/verify
POST /auth/v1/user-tables/{collection}/reauth
POST /auth/v1/user-tables/{collection}/webauthn/reauth/start
POST /auth/v1/user-tables/{collection}/webauthn/reauth/finish
POST /auth/v1/user-tables/{collection}/webauthn/login/start
POST /auth/v1/user-tables/{collection}/webauthn/login/finish
POST /auth/v1/user-tables/{collection}/webauthn/register/start
POST /auth/v1/user-tables/{collection}/webauthn/register/finish
GET  /auth/v1/user-tables/{collection}/webauthn/credentials
DELETE /auth/v1/user-tables/{collection}/webauthn/credentials?name={name}
GET  /auth/v1/user-tables/{collection}/me
POST /auth/v1/user-tables/{collection}/logout
```

When a table enables email OTP, request a signup code with `{"identifier":"alice@example.test"}` at `/register/email-otp/request`. Submit the received code as `email_code` when creating the account. The code applies to that address and table. Registration verifies it before saving a password or issuing an API key.

An existing account with an unverified address can sign in with its existing method and verify its email from the account page. API clients use the same bearer session for `/email/verify/request` with `{}` and `/email/verify` with `{"code":"..."}`. Email OTP login becomes available after ownership is verified.

When `password` is enabled, registration requires matching password values.

```json
{
  "identifier": "alice@example.test",
  "password": "current strong password",
  "password_confirmation": "current strong password",
  "fields": {
    "display_name": "Alice"
  }
}
```

If the user table enables `api_key`, registration creates an API key and returns it in `api_key`. The plaintext key is shown only in that registration response. Only its SHA-256 digest is stored. A table can enable `api_key` without `password`; its registration request can omit both password fields.

```json
{
  "identifier": "device@example.test",
  "fields": {
    "display_name": "Device"
  }
}
```

Login returns a random opaque token. Only its SHA-256 digest is stored.

```json
{
  "method": "password",
  "identifier": "alice@example.test",
  "password": "current strong password"
}
```

For a user table that enables API-key login, use the key returned during registration:

```json
{
  "method": "api_key",
  "identifier": "alice@example.test",
  "api_key": "opaque registration response value"
}
```

Use the returned token as `Authorization: Bearer <token>` for `/me` and `/logout`. The default session lifetime is 24 hours.

## Email codes and passkeys

Request an email code with the table email identifier.

```text
POST /auth/v1/user-tables/{collection}/email-otp/request
```

```json
{"identifier":"alice@example.test"}
```

The endpoint returns `202 Accepted` whether or not the address belongs to an active account. Submit the received code to `/login` with `method: "email_otp"`, the same `identifier`, and `code`.

Passkey login is discoverable. Start it with no request body.

```text
POST /auth/v1/user-tables/{collection}/webauthn/login/start
POST /auth/v1/user-tables/{collection}/webauthn/login/finish
GoAuthy-WebAuthn-Ceremony: {ceremony}
```

The start response contains `public_key`, `ceremony`, and `expires_at`. It sets an HttpOnly, same-site flow cookie scoped to the API login prefix. Send the browser assertion as JSON to finish. Send the ceremony value in the `GoAuthy-WebAuthn-Ceremony` header. Do not send an identifier.

Passkey registration requires an existing user table session. Start it with a bearer token and a passkey name.

```text
POST /auth/v1/user-tables/{collection}/webauthn/register/start
POST /auth/v1/user-tables/{collection}/webauthn/register/finish
Authorization: Bearer {token}
GoAuthy-WebAuthn-Ceremony: {ceremony}
```

```json
{"name":"Laptop"}
```

Send the WebAuthn attestation response as JSON to registration finish. The server reads the passkey name from the ceremony. Use the bearer token to list and delete credentials. Delete a credential with `DELETE /auth/v1/user-tables/{collection}/webauthn/credentials?name={name}`.

Browser clients use the equivalent same-site routes under `/auth/user-tables/{collection}/webauthn`. These routes use the table session cookie. Registration and deletion also require a same-origin `X-CSRF-Token` value. The server verifies the user on the authenticator during both registration and sign-in.

## Confirming a sign-in method change

Confirm your identity before adding or removing a passkey or connecting a provider. The confirmation expires after five minutes and authorizes one change in the same session.

- For a password or table API key, send `method` and its credential to `/reauth`.
- For email OTP, send `{"method":"email_otp","send_code":true}` to `/reauth`. Submit the received code to the same endpoint with `method` and `code`.
- For an existing passkey, use `/webauthn/reauth/start` and `/webauthn/reauth/finish` in the same session. Pass the ceremony code in `GoAuthy-WebAuthn-Ceremony`.
- The account page can request fresh authentication from a linked OIDC provider that returns signed authentication time. A provider without this support requires another enabled method for confirmation.

## Provider sign-in and account linking

The user table login and signup pages render only the providers selected in `provider_ids`. Provider authorization reuses the provider's registered `/upstream/{provider_id}/callback` URI.

After the verified callback, the provider and subject are hashed into a table-local external key. A matching linked account receives a `provider` session.

- If the table has `registration_enabled: true` and uses an email identifier, an unlinked OIDC identity can create a new account only when the provider supplies a verified email.
- Required fields named `email`, `given_name`/`first_name`, `family_name`/`last_name`, or `name`/`display_name` are populated from verified claims when available. Other required fields block automatic creation.
- With `registration_enabled: false`, an unknown provider identity is rejected. The user must sign in with an existing account and connect the provider from the account page.
- Username tables do not invent a username from provider data. Provider login is available for linked accounts, and unknown identities require an existing-account link.
- An account page connection starts at `/auth/user-tables/{collection}/oidc/{provider}/start?mode=link` and is bound to the current table session and browser transaction.
- Provider removal is rejected while the table has links for that provider.

```text
GET /auth/user-tables/{collection}/oidc/{provider}/start
GET /auth/user-tables/{collection}/oidc/{provider}/start?mode=link
```

## Browser pages

The same user table configuration renders the browser pages.

```text
GET  /auth/user-tables/{collection}/signup
POST /auth/user-tables/{collection}/signup
GET  /auth/user-tables/{collection}/login
POST /auth/user-tables/{collection}/login
GET  /auth/user-tables/{collection}/account
POST /auth/user-tables/{collection}/logout
```

The signup page asks for the configured identifier and dynamic fields. It also asks for password and confirmation when `password` is enabled. When API-key login is enabled, the signup result shows the API key once. The login page emits a separate form for each local method and a button for each selected provider. Forms use a session-independent CSRF cookie and hidden token.

## Security boundaries

- User table users, credentials, and sessions are separate from `identity_users`.
- User table sessions use opaque bearer tokens and do not mint OIDC access tokens.
- User table external links are scoped by table and provider. A provider identity linked in one table is not automatically linked in another.
- Provider callbacks use a one-use transaction, browser binding cookie, PKCE where supported, nonce and ID-token verification for OIDC, and live provider-version checks.
- Email is not required for a username user table.
- Password-enabled tables use GoAuthy's Argon2id hash and default password policy.
- Login attempts use the deployment login-attempt quota. Public registration uses the separate open-registration quota.
- Field names, types, lengths, select options, unknown fields, and required values are validated before writes.
- A user table and its users are limited to its own path used at account creation and login.
- Dynamic fields are profile data. They do not grant roles or bypass the existing RBAC boundary.

## Roles, groups, and MFA administration

Service roles and groups are separate for each table. They can have the same names as roles and groups in another table. They do not grant GoAuthy administration privileges. Manage them in **Service users**, or use these administrator endpoints:

```text
GET/POST        /auth/v1/user-tables/{collection_id}/roles
GET/PUT/DELETE  /auth/v1/user-tables/{collection_id}/roles/{role_id}
GET/POST        /auth/v1/user-tables/{collection_id}/groups
GET/PUT/DELETE  /auth/v1/user-tables/{collection_id}/groups/{group_id}
GET/PATCH       /auth/v1/user-tables/{collection_id}/users/{user_id}/memberships
GET             /auth/v1/user-tables/{collection_id}/users/{user_id}/mfa
POST            /auth/v1/user-tables/{collection_id}/users/{user_id}/mfa/reset
```

Membership PATCH replaces each supplied list with `{"roles":["role-name"]}` or `{"groups":["group-name"]}`; an omitted list is preserved. Role, group, and membership writes check the current revision within the transaction. Browser writes require the administrator CSRF token. Account and membership ownership are checked in the final transaction.

Self-service factor removal keeps at least one local passkey unless the user has freshly verified a trusted upstream MFA alternative. Use the administrator recovery flow when the last factor is lost.

**Reset local MFA** clears local passkeys, revokes account sessions, and permits one enrollment recovery for 15 minutes after primary reauthentication. It cannot reset an external provider's factors. Fresh MFA evidence lasts five minutes for step-up and sensitive changes; a successful MFA session retains the normal original source-session expiry. A pending login response omits the account profile until MFA succeeds.

For device authorization, open `/auth/user-tables/{collection}/device/verify?user_code=...`. Sign-in returns to that table's pending review. Approval requires a separate confirmation and any required MFA. The approval captures its authentication session; later polling uses that exact event and does not select a newer proof. Table sessions and device review CSRF cookies cannot approve a request bound to another table.
