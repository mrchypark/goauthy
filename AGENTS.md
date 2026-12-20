# AGENTS.md

Repository guidance for coding agents working in GoAuthy.

## UI & `elysdui`

- **Use `elysdui` maximally** for every interactive web page and template. Read [.agents/skills/elysdui/SKILL.md](.agents/skills/elysdui/SKILL.md) before creating or editing HTML templates, UI components, or stylesheets.
- Always include `{{template "goauthy-head" <base>}}` (which loads `app.css`, `ely-controls.css`, `ely-patterns.css`, `brand.css`, and `provider-buttons.css` from `internal/ui`) followed by `<link rel="stylesheet" href="<base>/auth/v1/theme/global.css">` (and client theme URL when applicable).
- Use `elysdui` native templates and slots (`{{template "button" ...}}` / `data-slot="button"`, `data-slot="input"`, `{{template "badge" ...}}`, `{{template "alert" ...}}`). Do not reintroduce removed legacy `.button` classes or ad-hoc CSS when an `elysdui` primitive exists.
- The only intentional exceptions to `goauthy-head` are outbound HTML email templates (`internal/recovery/*mail*.go`, `smtp.go`, where mail clients strip external stylesheets) and the bundled Swagger UI (`internal/apidocs/http.go`, which still loads `brand.css` and `theme/global.css`).
- Preserve strict CSP on HTML responses: no new `unsafe-inline`, `unsafe-eval`, external CDNs, or external fonts.

## Security & Storage Invariants

- Replicated state and migrations live in embedded `*rhiza.DB` (`internal/storage/migrate.go`). Evaluate authorization and fencing predicates inside the same linearizable transaction.
- Seal secrets (OAuth clients, passkeys, TOTP secrets, upstream credentials, KV values) with `*oidc.Keyring` GAOP purpose-scoped envelopes (`SealEnvelope` / `OpenEnvelope`). Never log or expose secret material in HTML status pages or error messages.
- Browser-only endpoints enforce session binding, CSRF tokens (`X-CSRF-Token` or `csrf_token` form field), and same-origin / `Sec-Fetch-Site` checks.
- Keep `user_table` (`ut:<table-id>:<account-id>`) and `_admin` namespaces strictly isolated; never conflate matching emails or role names across tables.
- Default HA deployment is **no-PVC** (`emptyDir` + `before-ack` object-store publication via `rhiza-operator` and `RhizaCluster`). Do not introduce PVCs into `deploy/managed-ha*`.

## Verification

- Build & vet: `go build ./...` and `go vet ./cmd/... ./internal/...`
- Focused Go tests (with race detector for auth/storage/TOTP): `go test -race -count=1 ./internal/totp ./internal/ui`
- Admin/account UI JS tests: `node internal/admin/login_collections_ui_test.js`, `node internal/admin/clients_ui_test.js`
- Real VersityGW S3 backup/restore gates: `GOAUTHY_TEST_DOCKER_CONTEXT=kiri sh scripts/e2e-no-pvc-s3.sh [operator|scheduled|checkpoint-busy|recovery]`
