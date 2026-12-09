# Rhiza startup close guard

The current integration candidate pins Rhiza `v0.30.3`, resolving to upstream
commit
[`e0626a3b9d15c63eabc4edc559fa00c94004e3df`](https://github.com/mrchypark/rhiza/commit/e0626a3b9d15c63eabc4edc559fa00c94004e3df).
This stable release includes the LocalArchive 1-PUT tail commit and barrier
batching ([#432](https://github.com/mrchypark/rhiza/pull/432)) and the cluster
before-ack optimistic CAS path ([#433](https://github.com/mrchypark/rhiza/pull/433))
plus the local-gc-control reduction ([#436](https://github.com/mrchypark/rhiza/pull/436)).
The bounded integration scope is single-node `standalone-local` object-store
recovery without an operator; it does not qualify managed HA. See the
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
