# User-table identity design

## Status

This document records a proposed design. It does not describe current runtime behavior.

## Current separation

User tables hold table-local accounts, credentials, external links, and opaque table sessions. They are separate from the global `identity_users` store. They do not issue OAuth or OIDC tokens.

OAuth and OIDC clients currently authenticate against the global identity system. A user-table account is not an OIDC subject. A table session is not an authorization session.

## Decision: explicit client binding

An OIDC client must explicitly select one user table as its user source. A client that uses user authentication must make this selection. There is no implicit fallback from an unbound client to a user table.

The administrator table is the default table created at bootstrap and the first supported OIDC user source. During migration it represents the current global account namespace, including existing non-administrator identities, so clients retain their existing subjects. Administrator access requires the default table and an explicit administrator role.

A client binding is immutable for an authorization transaction. The server reads it before login and uses it for the complete transaction.

## Proposed account namespaces and operator enablement

Each user source has a distinct account namespace.

- The default administrator table represents the existing global `identity_users` namespace during rollout.
- Each user table is a separate namespace identified by its table ID.
- An account identifier is unique only inside its namespace.
- An operator enables a user table for OIDC only through an explicit administrator action.
- An operator can bind only an enabled table to a client.

Enabling a table for OIDC does not change its existing direct-login behavior. It only makes the table eligible for client bindings.

## Bootstrap

Bootstrap creates the default administrator table, seeds its first administrator using the configured bootstrap identity, and binds the bootstrap OIDC client to that table. Creating a service table and enabling or binding it for OIDC are separate operator actions.

## Per-client identity lifecycle

1. The authorization request identifies the OIDC client.
2. The server loads the client binding and selects its user source.
3. The login flow accepts only an account from that source.
4. On successful authentication, the server creates an authorization session that records the client ID, user-source ID, account ID, and subject.
5. Token issuance uses the issuer configured for the server. It uses the stored subject and session values. It does not derive them again from a mutable client binding.
6. Claim resolution reads only data allowed for the selected user source and the requested scopes.
7. Logout, session inspection, revocation, and back-channel logout use the stored OIDC session. They must not affect an unrelated user-table session unless a later design explicitly links the two lifecycles.

The issuer remains server-wide. Binding a different user table does not create a different issuer.

## Subject and claim rules

The OIDC `sub` value must be stable for the lifetime of an account within its user source. It must include, or be derived from, the user-source namespace so equal account IDs from different tables cannot collide.

Claims must not expose table-only fields by default. The initial administrator-table design keeps existing identity-claim behavior. A later design must define a claim allowlist and scope rules. It must also define type conversion and behavior for removed fields before it issues claims from dynamic table fields.

## Migration and acceptance

The first migration creates an administrator-table binding for every existing OIDC client that uses user authentication. Existing clients continue to use the existing issuer, subjects, claims, and sessions.

New user-table bindings require an explicit client update. A new binding affects only authorization transactions that start after the update. Existing authorization sessions retain their stored source and subject until expiry or revocation.

Acceptance criteria:

- An existing client has the administrator-table binding after migration.
- An unbound client cannot authenticate a user through a user table.
- A client bound to one table cannot authenticate an account from another table.
- Equal account IDs in different namespaces result in different OIDC subjects.
- Updating a client binding does not change an existing authorization session or token subject.
- Table sessions remain separate from OIDC authorization sessions.
- Existing administrator-client behavior remains unchanged after migration.

## Open questions

- What client types require a user-source binding, and how are machine-only clients represented?
- Can an operator disable an OIDC-enabled table while clients or authorization sessions still reference it?
- Can an operator update a client binding after the client issues tokens, and what confirmation must the operator provide?
- What account status, recovery, and provider-link events revoke OIDC sessions?
- Which user-table fields can become claims, and how do scopes and consent control them?
- Do pairwise subjects need a per-client sector identifier for user-table accounts?
- How do SCIM, RBAC, audit logs, and back-channel logout identify the user source?
