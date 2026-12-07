# metrics

## Overview
`metrics` provides an isolated Prometheus `Registry`, bounded-cardinality HTTP instrumentation middleware, Bearer-authenticated metrics exposition, and typed counters/histograms for database readiness, pool gauges, security outcomes, API-key audit suppression, and authentication stages.

## Interface
- Stage enum: `AuthStage` and its 12 constants (`AuthStageCredentialLookup` through `AuthStagePolicySuccess`) in [metrics.go](metrics.go#L98-L113).
- Registry and HTTP handlers: `Registry`, `NewRegistry`, `Registry.Handler`, `AuthenticatedHandler`, and `Registry.Instrument` in [metrics.go](metrics.go#L136-L410).
- Recording methods: `DBReadiness`, `DBPool`, `AuthSuccess`, `AuthFailure`, `TokenOK`, `TokenReject`, `APIKeyAuthFailureSuppressedInterval`, `APIKeyAuthFailureSuppressedBusy`, `APIKeyAuthFailureStatementFailed`, `APIKeyAuthFailureStorageFailed`, `APIKeyAuthFailureWriteSuccess`, `DBQueryDuration`, `AuthStageDuration`, and `AuthStageCanceledCompletion` in [metrics.go](metrics.go).
- Test collector accessors: `AuthSuccessCounter`, `AuthFailureCounter`, `TokenOKCounter`, `AuthStageDurationCollector`, and `TokenRejectCounter` in [metrics.go](metrics.go).

## Invariants
- Never registers collectors on `prometheus.DefaultRegisterer`; every `Registry` owns a private `prometheus.Registry` ([metrics.go:newRegistry](metrics.go#L179-L185)).
- HTTP labels are strictly bounded (`sanitizeMethod`, `classifyRoute` -> `/`, `/oidc/*`, `/auth/*`, `/other`, and `classifyStatus` -> `1xx`..`5xx`), and `AuthStageDuration` / `AuthStageCanceledCompletion` ignore nil registries, unknown `AuthStage` values, and NaN/Inf/negative durations ([metrics.go:classifyRoute](metrics.go#L60-L89), [metrics.go:AuthStageDuration](metrics.go#L524-L539)).
- `AuthenticatedHandler` compares SHA-256 digests in constant time and rejects Bearer tokens containing whitespace, CR/LF, or commas ([metrics.go:AuthenticatedHandler](metrics.go#L340-L398)).

## Side Effects
- Mutates in-memory Prometheus counters, gauges, and histograms; `Handler` serves text-format metrics over HTTP.
- `Instrument` writes a `slog` warning for requests that take at least 250 ms. This is the fixed default and does not require Prometheus scraping or OTLP export. The fixed log fields are `operation` (`login`, `authorize`, `token`, or `other`), `method`, `route_class`, `status_class`, and `duration`. `operation` maps only `/auth/login`, `/account/login`, `/oidc/device/login`, `/account/connection-login`, `/oidc/authorize`, and `/oidc/token`; it is log-only and does not change the Prometheus label contract. The logger does not receive raw routes, queries, headers, identities, SQL, errors, or credentials.

## Verification
- Run: `go test ./internal/metrics`
