# Rhiza startup close guard

The current integration candidate pins Rhiza `v0.48.7`, resolving to upstream
commit
[`a7b053f3ecfde8d86f273a6bd9c55921a737bd5d`](https://github.com/mrchypark/rhiza/commit/a7b053f3ecfde8d86f273a6bd9c55921a737bd5d).

## Embedded GuardOnly

The [GuardOnly test overlay](../deploy/managed-ha-guard) uses a fresh
namespace and archive prefix. Existing clusters stay on the ordinary
managed profile. Do not enable this option in place. See the upstream
[recovery protocol](https://github.com/mrchypark/rhiza/blob/v0.48.7/docs/guarded-before-ack-recovery.md).

Use three ephemeral voters, BeforeAck and an archive that supports
conditional HEAD updates. Pin the writer, initializer and operator by
digest. Keep the runtime Secret immutable. The controller authenticates
the GoAuthy execution host at `/recovery/probe` with the configured admin
token and checks the signed nonce response. Restrict this HTTP path to the
operator and protect pod traffic. Do not expose it through public ingress.

The test creates the client Service with the source UID and generation
zero after all three pods become ready. It checks the operator's armed
annotation, anonymous probe rejection and JWKS convergence. It then
scales the RhizaCluster from three to four voters and back to three.
The host needs get access to the goauthy-client Service to check for
recovery before scaling. Never overlap recovery and scaling. Upgrade
the RhizaCluster CRD from the pinned chart before updating an existing
operator. Helm does not upgrade CRDs on its own. The test does not
force a seal or a restore. Network isolation can trigger recovery even
when the original writers are healthy. The policy uses a 120-second grace
period, a 600-second cooldown and one recovery per day. It does not opt
into data loss.

To run on kiri, preload a GoAuthy image in the node or use a pullable
image. Set WRITER to the full repository@sha256 digest. The runner
renders the fixture placeholders and removes its temporary namespace.
Do not apply the fixture directly.

```sh
GOAUTHY_E2E_DOCKER_CONTEXT=kiri GOAUTHY_E2E_KUBE_CONTEXT=kiri \
GOAUTHY_E2E_GUARD_IMAGE="${WRITER:?set the writer image digest}" \
go test -tags=e2e ./e2e/managedha -count=1 -timeout=20m \
  -run '^TestManagedHAKiriK8sEmbeddedGuardOnly$'
```

On 2026-12-15, the v0.38.0 smoke test passed on single-node ARM64 kiri
with VersityGW v1.8.0. All three Pods served identical JWKS responses,
rejected anonymous probes with HTTP 403 and passed operator arming.
This run did not exercise generation replacement or cloud storage.

## Operator-managed embedded SQL

The [managed HA overlay](../deploy/managed-ha) uses the official
[Rhiza Helm chart](https://github.com/mrchypark/rhiza/tree/v0.48.7/deploy/helm/rhiza-operator)
from the pinned Go module. Install it in a dedicated namespace before
applying the workload. The E2E runner handles installation and cleanup.
Helm preserves shared CRDs. Check existing CRDs for the required
[v1alpha2 replicas field](https://github.com/mrchypark/rhiza/releases/tag/v0.31.0)
before upgrading. Only one operator should watch this namespace.

The operator owns the Deployment, Pod identities, initialization and replica
changes. Since Rhiza `v0.47.0`, `EmbeddedRuntime` has been removed and
NoPVC generation-guard fields (`WriterImage`, `Service`, `Policy`) live at the
top level of `V1Alpha2RuntimeProfile`. The VersityGW Job only provisions the
test bucket.
Use real Secrets in a production deployment. The overlay uses fixture keys
and mounts an explicit inventory of active and retiring master keys.

GoAuthy passes the verified environment and profile to `managedruntime.Open`.
Rhiza starts and stops the replacement loop. GoAuthy watches the certified
membership for DCR trust and master-key retirement. Direct profiles use
their existing GoAuthy configuration.

### Write outcomes

BeforeAck requires durable publication before a successful acknowledgement.
A timeout can still leave the caller without that acknowledgement. On
`ErrCommitUnknown`, GoAuthy calls `Host.RecoverRequest` through its
[ResolveExecute adapter](../internal/managedha/database.go). This checks the
retained original and returns the SQL statement results. The smaller
`managedruntime.App` interface only exposes `RequestStatus` for lookups.
An unknown or expired receipt does not authorize a success response.
Async DR is outside this profile and can lose acknowledged writes.

Request a change with `kubectl --context kiri -n <namespace> scale rhizacluster/goauthy --replicas=4`.
Check `status.appliedVoterCount`, `status.replicas`, terminal repair evidence
and Pod readiness before requesting the next change. Manual voter removal
cannot authorize a replica change. The host clears a scale step after every
Pod reports Ready. GoAuthy can reconcile DCR trust once the terminal record
matches the current step, generation, Deployment, configuration and voter set.
While a downscale is pending, only the readiness probe can check trust
against the previous roster with the same config ID and voter count.
Mutations and retirement still require settled membership.

### Local verification on 2026-12-15

All six `TestManagedHAKiriK8s` scenarios passed with the official Rhiza
v0.37.0 Helm operator on single-node ARM64 kiri (k3s v1.37.1, VersityGW
v1.8.0). Buildx built the full GoAuthy Dockerfile. The run covered JWKS
convergence, emptyDir replacement with add-before-remove, BeforeAck outage
and recovery, dynamic client registration and key retirement membership,
cleanup, and certified 3 → 4 → 3 scaling with unchanged JWKS. S3 through
S6 ran separately after the host capacity preflight interrupted the first
run. Multi-node failure domains remain unverified.

The operator's application template supports readiness probes only.
The previous startup and liveness probes are absent from this deployment.

Reproduce with `scripts/e2e-managedha-suite.sh --kiri-k8s` on
a disposable cluster with at least 12 GiB free and inotify instances ≥ 256.

A separate synthetic archive check used the v0.30.3 producer module graph
and v0.37.0 consumer. Retained startup, two cold restores, receipt replay,
duplicate prevention and a new write passed. The checked-in compatibility
script keeps its earlier v0.27.6 baseline.

The separate Local archive compatibility test covers single-node
`standalone-local` object-store recovery. See the
[verification scope and reproduction commands](no-pvc-dr.md#current-rhiza-integration).
The earlier v0.21.2 release reconciled a lost Local maintenance-release acknowledgement only
after stable readback proves the exact expected free control at a changed
object version. Work errors and cancellation remain errors; this does not
clear orphaned held controls. The public API and archive format are unchanged.
The earlier v0.21.1 release at
[`66e2416b52e3d64aa86134b7b0c8b70c5ace88be`](https://github.com/mrchypark/rhiza/commit/66e2416b52e3d64aa86134b7b0c8b70c5ace88be)
was documentation-only over v0.21.0.
Older documentation cited the official Rhiza `v0.19.0` release (commit
[`abb87a0336cba8fee3fd1d9e5a0bf797de5b25b8`](https://github.com/mrchypark/rhiza/commit/abb87a0336cba8fee3fd1d9e5a0bf797de5b25b8),
[release tag](https://github.com/mrchypark/rhiza/releases/tag/v0.19.0)); that citation
and the related v0.19.1 pseudo-version describe an earlier build.
This build uses `github.com/mrchypark/latticedb-go v0.17.0` with a fresh `DataDir`,
unused cluster ID, and unused object-store namespace. Existing-data migration is
out of scope and unsupported. Before an upgrade, create and retain a backup: a
Graph catalog written by LatticeDB Go v0.17.0 cannot be reopened by v0.16.1.
No in-place downgrade is supported, including for SQL/KV workloads, because
Graph siblings can share storage. Mixed-version HA and rolling upgrades are not
qualified. The HA manifests' default `RollingUpdate` is not a qualified upgrade
procedure. Quiesce writes and verify a restorable pre-upgrade backup before
terminating `emptyDir` pods. Old and new versions must not coexist. For rollback,
use fresh storage restored from the pre-upgrade backup. Writes after the recovery
point are lost.
Rhiza's SQL execution policy changes from 4 to 7; earlier materializers,
checkpoints and history are rejected. Mixed-version peers and downgrade are
unsupported. The earlier citation links to the
[official v0.19.0 release](https://github.com/mrchypark/rhiza/releases/tag/v0.19.0).
After Rhiza opens, `cmd/goauthy` starts the existing HTTP listener and answers
canonical `GET /livez` while waiting for `DB.Ready()` and then initializing the
schema and application. `GOAUTHY_RHIZA_STARTUP_TIMEOUT` controls that wait; its
default is 10 minutes, matching the HA startup probe budget, with accepted values
from 1 second through 1 hour. The HA manifests set the same 10-minute value
explicitly. `/readyz` and all application routes return 503 until initialization
finishes; the complete existing handler is then published atomically. Readiness
still performs the existing quorum-backed linearizable check. TLS and request
draining apply from the first accepted connection.

The startup defer closes `DB.Close()` on startup failure as well as graceful
shutdown (verified safe on Rhiza v0.27.3 via `TestRhizaV0273EarlyCloseAndReopen`
so WAL/DataDir are not left unclosed across container restarts). Only when
graceful shutdown fails to drain active request handlers within the cleanup
budget does `runLifecycle` skip `DB.Close()`.

The GoAuthy startup-close regression test verifies this guard. One fresh local
v0.18.0 diagnostic with three logical GoAuthy members on one Kind node and a Versity
fixture completed its scheduled IAM/API and drain checks on first startup
without GoAuthy restarts. See the [Run 25 evidence](measurements/saas-isolation-113-local/README.md).
That historical run does not qualify the current pinned Rhiza revision, data
integrity after an early close and cold reopen, physical host failure tolerance,
production qualification, or existing-data migration. The current isolated
Local archive launcher fixes both producer dependencies at Rhiza v0.27.6 and
LatticeDB Go v0.13.0, and checks both dependency versions in each built binary.
See [the no-PVC recovery and upgrade contract](no-pvc-dr.md).
