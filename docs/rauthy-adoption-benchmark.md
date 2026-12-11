# Rauthy release adoption benchmark

## Scope and method

This note benchmarks Rauthy releases from `v0.33.0` (2025-12-09) through
`v0.38.2` (2026-12-06) against the current GoAuthy source and documentation.
It separates protocol and product gaps that can be ported from Rauthy-specific
runtime changes that do not apply to GoAuthy.

Status labels:

- **Qualified**: implemented and covered by the evidence linked from
  `docs/status.md` or the current package tests.
- **Preview**: implemented, with a bounded or opt-in contract.
- **Partial**: a useful subset exists, but the complete product contract does not.
- **Missing**: no current implementation.
- **N/A**: Rauthy-specific runtime or packaging work with no GoAuthy equivalent.

The historical tables in `docs/status.md` are snapshots, not current completion
metrics. This benchmark was checked against the source on 2026-12-09.

## 1. OIDC and OAuth protocol

| Capability | GoAuthy status | Gap | Phase |
|---|---|---|---|
| RFC 8414 Authorization Server Metadata | Qualified | None for the main issuer path. Path-insertion metadata remains preview. | - |
| RFC 8707 Resource Indicators | Qualified | Exact resource admission and refresh persistence exist. | - |
| RFC 8693 Token Exchange | Preview | Cross-client, user claims, actor chains, DPoP output, and machine subject mapping exist. `may_act` and external JWT/SAML inputs are not required by the pinned Rauthy exchange. | 1 (decision only) |
| RFC 8252 loopback redirects | Preview | Opt-in dynamic public clients only. | - |
| RFC 9207 `iss` in authorization responses | Qualified | Success and error redirects carry the configured issuer. | - |
| RFC 9068 `at+jwt` access-token type | Preview (opt-in) | `GOAUTHY_RFC9068_AT_JWT` switches the JWT header type. The default remains `JWT` for client compatibility. | 1 |
| ID-JAG via Token Exchange | Missing | Needs an explicit audience, client, resource, scope, and signing policy. | 1 (design) |
| OIDC discovery path insertion | Partial | Main discovery is qualified; broader path-insertion parity is pending. | 2 |

## 2. Security hardening

| Capability | GoAuthy status | Gap | Phase |
|---|---|---|---|
| Exact redirect URI and post-logout redirect validation | Qualified | Existing exact matching and response-parameter rejection. | - |
| Outbound SSRF and private-address controls | Qualified | CIMD, backchannel, SCIM, SaaS, and notification clients fail closed. | - |
| Credential-stuffing and user-enumeration defenses | Preview | Login policy, IP blacklist, and timing behavior exist; parity needs a focused matrix. | 2 |
| Token refresh and authorization-code error handling | Qualified | Recent error-code and replay fixes are covered. | - |
| DPoP | Qualified | Authorization-code, refresh, UserInfo, client-credentials, Device, and exchange subsets. | - |
| WebAuthn attestation and resident-key policy | Preview (opt-in) | Resident keys are preferred on registration and required for passkey-only accounts; username-less discoverable login is implemented. `GOAUTHY_PASSKEY_ATTESTATION=required` loads a FIDO MDS3 BLOB, requests direct attestation, and rejects registrations without a verified AAGUID entry and trust chain. | 2 |
| Consent grants | Preview (opt-in) | Schema v118 stores per-subject/client grants. `GOAUTHY_CONSENT_CLIENT_IDS` enables enforcement; the login screen appears for configured clients and `prompt=consent`, refresh rejects revoked or narrower grants, and the account page lists and revokes approvals. Device and FedCM stay exempt because each already has an explicit approval boundary. | 2 |
| Per-client MFA policy | Preview (matrix documented) | Bootstrap force-MFA, managed-client `force_mfa`, DCR rejection, and device/password grant checks exist. The client-scoped versus global split is recorded below. | 2 |
| Password lifecycle counters and policy | Partial (global by design) | Argon2id, PoW, reset, history, valid-days, and timing controls are deployment-global. A per-client password policy is not defined because the credential is shared across clients. | 2 |

## 3. HA and operations

| Capability | GoAuthy status | Gap | Phase |
|---|---|---|---|
| Durable before-ack and async publication | Qualified / Preview | Rhiza `v0.30.3` is pinned. `standalone-local` async is the low-latency opt-in. | - |
| Backup and restore | Qualified | Supported for the shared archive profiles. `standalone-local` intentionally rejects `goauthy-backup`. | - |
| Metrics and slow-stage diagnostics | Preview | Internal metrics and bounded slow request/stage logs exist. External dashboards and alert contracts remain open. | 3 |
| Rolling upgrades and mixed-version operation | Not qualified (retained) | The explicit non-qualification stays; [no-pvc-dr.md](no-pvc-dr.md) requires a quiesced, backed-up full-stop upgrade. | 3 |
| Bootstrap reconcile | Audited | The supported contract is additive-only; removal, credential reset, and ID reuse are deliberately rejected. Details below. | 3 |
| Rolling application log files | Preview (opt-in) | `GOAUTHY_LOG_FILE` mirrors slog output into daily files with `GOAUTHY_LOG_FILE_KEEP_FOR` retention. stdout/stderr remains the default. | 3 |
| Hiqlite 0.17, shutdown delay, backup API | N/A | GoAuthy uses Rhiza, not Hiqlite. | - |

## 4. Enterprise and passkey

| Capability | GoAuthy status | Gap | Phase |
|---|---|---|---|
| SCIM 2.0 user and group provisioning | Preview | Core client and fixtures exist. Full lifecycle and HA qualification remain bounded. | 2 |
| API keys and bootstrap | Qualified / Preview | Scoped keys, bootstrap loading, and key management exist. Broader HA qualification remains open. | 2 |
| Email OTP | Qualified / Preview | Recovery OTP and SMTP outbox exist. Full MFA policy parity remains open. | 2 |
| Passkeys and MFA step-up | Preview | Registration, login, and step-up exist. Resident-key and attestation parity are incomplete. | 2 |
| Delegated group administration | Partial | Membership PATCH and delegated create/update policy exist. A three-pod Kind gate (`TestDelegatedGroupAdminHA`, before and after pod-0 replacement) is wired; its live run is not yet recorded. | 2 |
| Consent and Terms of Service grants | Missing | No consent grant table or login consent screen. ToS acceptance is not a durable grant. | 2 |
| LDAP server and PAM/NSS host login | Preview | `GOAUTHY_LDAP_ENABLED` serves a read-only LDAPS directory with client and user binds under `cn=<client>,ou=clients,<base>`. Entries include `posixAccount`/`posixGroup` with stable `uidNumber`/`gidNumber`, so SSSD's LDAP provider can own NSS. `GOAUTHY_PAM_TOKEN_FILE` enables `/pam/preflight`, `/pam/login`, and `/pam/getent`; `GOAUTHY_NSS_TOKEN_FILE` grants a read-only getent token. Both paths require the `goauthy_pam` role and a local password. The PAM module and local agent live in `goauthy-pam-nss`. | 3 |
| Open registration | Preview | PoW and domain restrictions exist. Captcha and passkey-first registration remain open. | 2 |
| Custom claims, roles, and scoped groups | Qualified / Preview | JWT claims and RBAC exist. Delegated assignment and full Kind evidence remain bounded. | 2 |

## Adoption phases

### Phase 1: protocol parity

1. RFC 9207 `iss` is qualified for success and error authorization responses
   (PR #240).
2. RFC 9068 `at+jwt` is available through `GOAUTHY_RFC9068_AT_JWT`. The
   default remains the current `JWT` header until clients are qualified.
3. Decide ID-JAG scope and signing/audience policy.
4. Record a decision for `may_act` and external JWT/SAML token exchange. The
   pinned Rauthy exchange does not require them today.

### Phase 1 decisions

- `may_act`, external JWT inputs, and external SAML inputs are not required by
  the pinned Rauthy exchange. Do not add them without a concrete consumer and
  a threat model for delegated actor authorization.
- ID-JAG remains a design item. It needs an explicit Resource Authorization
  Server audience, allowed client list, resource/scope allow-list, signing
  algorithm, and revocation/replay behavior before implementation.

### Phase 2: security and enterprise

1. Consent grants: schema v118, the login consent screen, refresh enforcement,
   and account-side listing/revocation are implemented behind
   `GOAUTHY_CONSENT_CLIENT_IDS`. Device (user-code approval) and FedCM
   (browser permission prompt) are explicit exemptions.
2. WebAuthn: resident-key registration, username-less discoverable login, and
   opt-in FIDO MDS attestation are implemented. Existing non-discoverable
   passkeys keep working with the username-first flow.
3. Delegated group administrator: the three-pod Kind gate is wired in
   `scripts/e2e-admin-ha-kind.sh`. Live evidence remains open.
4. Define per-client MFA and password lifecycle policy matrices.

### Phase 3: platform and operations

1. Add LDAP/PAM/NSS support as a separate product surface with its own threat
   model and host-level tests.
2. Qualify rolling upgrades and mixed-version operation, or keep the current
   explicit non-qualification in deployment documentation.
3. Add rolling application log files only if stdout collection is insufficient.
4. Audit managed bootstrap reconcile behavior and document the supported
   contract.

### Phase 2 decisions

- WebAuthn attestation: off by default. `GOAUTHY_PASSKEY_ATTESTATION=required`
  loads `GOAUTHY_PASSKEY_MDS_FILE` (a signed MDS3 BLOB), requests direct
  attestation, and verifies the AAGUID entry, trust anchor, status reports, and
  attestation types through the in-memory MDS provider. The file is read at
  startup, so operators refresh it by restarting with a new BLOB.
- Policy matrix: client-scoped controls are MFA (`force_mfa` on managed
  clients, `GOAUTHY_BOOTSTRAP_FORCE_MFA`, with DCR and device/password grants
  rejecting forced clients), group prefix, scopes, and resource audiences.
  Deployment-global controls are password rules, history, valid-days, recovery,
  session idle timeout, and the consent-client list. Password rules stay global
  because one account credential is shared by every client.

### Phase 3 decisions

- LDAP and PAM login: implemented as a read-only LDAPS bind/search server and
  a bearer-token `/pam/login` endpoint. Service binds use
  the OAuth client secret; user binds use the account password and require the
  `goauthy_pam` role. The directory exposes the fixed client subtree layout
  with `inetOrgPerson`/`posixAccount` users and `groupOfNames`/`posixGroup`
  groups. Schema v120 stores stable POSIX IDs. A user's primary group is named
  after the uid; if that name already belongs to an RBAC group, the primary
  group uses `<uid>-primary`. SSSD can use the LDAP provider for NSS and
  password authentication; MFA/passkey PAM goes through the local agent in
  `goauthy-pam-nss`.
- Rolling upgrades: retain the explicit non-qualification. [no-pvc-dr.md](no-pvc-dr.md)
  already requires quiescing writes, a restorable backup, and no mixed-version
  peers; the manifest `RollingUpdate` strategy is not a qualified procedure.
- Rolling log files: `GOAUTHY_LOG_FILE` enables a daily file sink that mirrors
  the same slog records as stdout/stderr. Files are created with mode 0600 and
  pruned after `GOAUTHY_LOG_FILE_KEEP_FOR` (default 7 days, minimum 1 hour).
  The directory must exist and is never created implicitly.
- Bootstrap reconcile: the supported contract is additive and idempotent.
  Every replica submits a byte-identical request keyed by subject, roles, and
  groups, so Rhiza deduplicates instead of materializing one mutation per pod.
  The bootstrap adds missing roles and groups, including `goauthy_admin`, and
  bumps the principal revision only when a membership is missing. It never
  resets the password, changes the identity mode, or revives a disabled user.
  Roles and groups removed from configuration remain in place; operators remove
  them through the admin API. The bootstrap client ID reservation is permanent
  and fails closed on a managed or DCR collision, and an expired generated
  bootstrap API-key secret is not re-minted.

## Not applicable to GoAuthy

- `aws-lc-rs` and OpenSSL removal: GoAuthy uses Go's cryptography packages.
- Hiqlite schema, backup, metrics, and shutdown changes: GoAuthy uses Rhiza.
- Sponsor reminder mail, Rust CLI packaging, and Rust SDK changes: separate
  Rauthy runtime concerns.

## Verification gates

- Protocol changes need exact redirect and response tests, not only handler
  status checks.
- Consent changes need schema migration, refresh/Device/FedCM regression
  coverage, and a browser flow.
- WebAuthn and LDAP/PAM changes need isolated host or browser tests and must not
  be qualified by unit tests alone.
- Any claim of parity must update `docs/status.md` or `docs/capabilities.md`
  with the exact gate and its limits.

## Sources

- Rauthy releases: [v0.38.2](https://github.com/sebadob/rauthy/releases/tag/v0.38.2),
  [v0.38.1](https://github.com/sebadob/rauthy/releases/tag/v0.38.1),
  [v0.38.0](https://github.com/sebadob/rauthy/releases/tag/v0.38.0),
  [v0.37.2](https://github.com/sebadob/rauthy/releases/tag/v0.37.2),
  [v0.37.1](https://github.com/sebadob/rauthy/releases/tag/v0.37.1),
  [v0.37.0](https://github.com/sebadob/rauthy/releases/tag/v0.37.0),
  [v0.36.2](https://github.com/sebadob/rauthy/releases/tag/v0.36.2),
  [v0.36.1](https://github.com/sebadob/rauthy/releases/tag/v0.36.1),
  [v0.36.0](https://github.com/sebadob/rauthy/releases/tag/v0.36.0),
  [v0.35.0](https://github.com/sebadob/rauthy/releases/tag/v0.35.0),
  [v0.33.0](https://github.com/sebadob/rauthy/releases/tag/v0.33.0).
- GoAuthy: [parity.md](parity.md), [features.md](features.md),
  [capabilities.md](capabilities.md), [status.md](status.md).
