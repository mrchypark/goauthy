# No-PVC and Object-Store DR Contract

## Problem Statement & Goals

GoAuthy is an OAuth 2.0 / OIDC identity provider built on **Rhiza** (an embedded replicated/consensus storage engine wrapping SQLite and **LatticeDB**) and a minimally patched **Fosite** fork. The default Kubernetes deployment uses **no GoAuthy PVC** (`DataDir` is a disposable `emptyDir`), relying on external S3 or GCS object storage for durable disaster recovery (DR).

For durable single-node operation, GoAuthy provides two distinct profiles configured via `GOAUTHY_RHIZA_PROFILE`:

| Profile | Rhiza Mode | Local `DataDir` | Object Store | Backup/Restore (`goauthy-backup`) | Periodic GC |
| --- | --- | --- | --- | --- | --- |
| `standalone` | `Local: false` | `emptyDir` | Required (S3/GCS) | Supported (`age` + Ed25519) | Disabled (`0`) |
| `standalone-local` (opt-in) | `Local: true` (`local/v1`) | `emptyDir` | Required (S3/GCS) | Rejected (incompatible format) | Enabled (`1h` / `24h` / `3` snapshots) |

- **Non-goals**: Automatic migration between `Local: false` (`standalone` / `cluster`) and `Local: true` (`standalone-local`), mixed-version peers, and in-place downgrade are unsupported. A local-directory copy is not a default DR mechanism.

---

## Alternatives Considered

| Option | Decision | Trade-off / Rejection Rationale |
| --- | --- | --- |
| **PVC-backed SQLite + volume snapshots** | Rejected as default | Couples pod scheduling and DR to node/AZ-local storage classes and CSI snapshot availability. |
| **External managed DB (Postgres/MySQL)** | Rejected | Introduces a separate database service, network hop, and external HA/backup operational surface. |
| **Rhiza `Local: true` (`standalone-local`) + `/goauthy-rhiza-init`** | Opt-in (`v0.27.4`) | Separates crash recovery (`Open`/`Close`) from service startup without a Rhiza operator, at the cost of `goauthy-backup` incompatibility and single-writer fencing reliance. |
| **Adapting `goauthy-backup` for `local/v1`** | Deferred | Requires a logical `*rhiza.DB` export/import boundary or `local/v1` codec adapter; currently rejected to avoid silent format corruption. |

---

## Opt-in `standalone-local` Profile

`GOAUTHY_RHIZA_PROFILE=standalone-local` runs a single GoAuthy process using Rhiza `Local: true` (`local/v1` archive format), required S3 or GCS object storage, and default `before-ack` durability (`EnsureDurable` + archive `SyncThrough` before acknowledging writes). S3 deployments can explicitly select async archival as described in the [standalone-local guide](../deploy/standalone-local/README.md#async-local-s3). Async introduces a data-loss window and does not meet the acknowledged-write recovery guarantee below. The restore init container still completes recovery with `before-ack` before starting the application.

- **Configuration constraints (`internal/storage/config.go`)**:
  - Rejects `GOAUTHY_RHIZA_CHECKPOINT_INTERVAL` overrides and uses Rhiza's 15-minute default (a `1s` override caused `node is not ready` during schema migration).
  - Rejects `GOAUTHY_BACKUP_ENABLED=true` and all `goauthy-backup` commands (`export`, `restore`, `create`, `publish`, `list`, `fetch`, `prune`).
  - Rejects `GOAUTHY_RHIZA_OBJECT_STORE_GC_*` overrides: `RhizaProfileStandaloneLocal` unconditionally sets `ObjStoreGCInterval=1h`, `ObjStoreGCGracePeriod=24h`, and `CheckpointRetainCount=3` (zero does not disable GC in Rhiza Local mode).
  - Rejects `cluster`-only peer/member/admin-token variables and `Azure` object storage.

### Init and Main Process (`/goauthy-rhiza-init`)

Rhiza `v0.28.0` uses an application-owned `Open`/`Close` init-container flow ([tagged Rhiza guide](https://github.com/mrchypark/rhiza/blob/v0.28.0/docs/local-init-container-recovery.md)):

1. **Init container (`/goauthy-rhiza-init`)**: Built into the GoAuthy image (`deploy/standalone-local/statefulset-patch.yaml`). It opens the Local database with the same `ClusterID`, `NodeID`, `DataDir`, and object-store configuration as `main`, using a context bounded by `GOAUTHY_RHIZA_STARTUP_TIMEOUT` (default 10 minutes; accepted range 1 second to 1 hour), and calls `Close` without running application SQL, migrations, or HTTP listeners. Any nonzero error blocks `main` from starting.
2. **Main container (`goauthy`)**: Mounts the same `DataDir` (`emptyDir`) read/write with identical object-store credentials. Rhiza validates the **local binding** (the local identity/history marker persisted inside `DataDir`, which survives container restarts in the same Pod but is lost when the Pod is deleted) and **archive binding** (remote `local/v1` archive identity), reconciling any uncheckpointed tail without a blind checkpoint redownload when histories match.
3. **Fail-closed greenfield rule**:
   - When a **local binding exists** in `DataDir`, missing, corrupt, partial, inaccessible, or maintenance-held remote history fails closed; preserve remote objects and investigate rather than clearing the prefix.
   - When **both the Local archive and local binding are absent** (true on every Pod replacement or prefix typo), Rhiza cannot distinguish a first install from total loss of remote history. Operators must verify via external inventory before authorizing a greenfield namespace.

---

## Current Rhiza Integration

GoAuthy pins Rhiza `v0.48.7` at [`7b6c8f9c3e8d22ae2d462c29bf6d2894ada2add6`](https://github.com/mrchypark/rhiza/commit/7b6c8f9c3e8d22ae2d462c29bf6d2894ada2add6) (Go `1.27.5+`). This release includes verified anchor root reuse in the Graph checkpoint publisher ([#542](https://github.com/mrchypark/rhiza/pull/542)), removal of unused `v1alpha2` `RhizaRecovery` resources ([#545](https://github.com/mrchypark/rhiza/pull/545)), bounded per-cluster reconcile context and expired leave wait surfacing ([#546](https://github.com/mrchypark/rhiza/pull/546)), the flattened NoPVC generation-guard runtime profile, `rollout restart` RS history preservation ([#538](https://github.com/mrchypark/rhiza/pull/538)), `appliedVoterIDs` sync ([#540](https://github.com/mrchypark/rhiza/pull/540)), and retains `github.com/mrchypark/latticedb-go v0.17.0`.

Before an upgrade, create and retain a backup. A Graph catalog written by LatticeDB Go v0.17.0 cannot be reopened by v0.16.1. No in-place downgrade is supported, including for SQL/KV workloads, because Graph siblings can share storage. Mixed-version HA and rolling upgrades are not qualified. The HA manifests' default `RollingUpdate` is not a qualified upgrade procedure. Quiesce writes and verify a restorable pre-upgrade backup before terminating `emptyDir` pods. Old and new versions must not coexist. For rollback, use fresh storage restored from the pre-upgrade backup. Writes after the recovery point are lost.

### Verification Commands

```sh
go test -mod=readonly -p 1 ./internal/storage ./cmd/goauthy-rhiza-init -run 'TestStandaloneLocal|TestRestoreInit' -count=1 -timeout=5m
go test -mod=readonly -race -p 1 ./internal/storage ./cmd/goauthy-rhiza-init ./cmd/goauthy -run 'TestStandaloneLocal|TestRestoreInit' -count=1 -timeout=5m
scripts/test-rhiza-local-upgrade.sh
scripts/test-rhiza-local-upgrade.sh --race
```

Historically, on macOS arm64, `scripts/test-rhiza-local-upgrade.sh` passed both normal and race runs using synthetic filesystem data for the `v0.24.0 -> v0.27.3` retained-directory upgrade, abrupt no-`Close` recovery, total `DataDir` loss recovery, keyring-sealed synthetic blob continuity, and negative node/prefix rejection. On 2026-11-24, the updated script passed normal and race runs on macOS arm64 for `v0.27.3 -> v0.27.4`, including retained and cold recovery. [PR176 final CI](https://github.com/mrchypark/goauthy/actions/runs/42146836993) covered S3/GCS/Azure SDK contracts and a Linux cross-version oracle on an older Rhiza version; it does not establish cloud or HA qualification for `v0.27.4`.

### Qualification Boundary

- **Historical `v0.27.3` evidence**: Single-node synthetic filesystem `Open`/`Close` recovery and `v0.24.0 -> v0.27.3` Local upgrade on macOS arm64, in normal and race runs.
- **`v0.27.4` evidence**: Single-node synthetic filesystem `v0.27.3 -> v0.27.4` Local upgrade and recovery on macOS arm64, in normal and race runs.
- **Current qualification boundary**: The isolated Local archive contract uses an exact Rhiza `v0.27.6` / LatticeDB Go `v0.13.0` producer and verifies both dependency versions in each built binary. Earlier results do not qualify this version. Packaged S3/GCS application recovery, Kubernetes deployment (`deploy/standalone-local`), managed HA, writer fencing, real account/token continuity, arbitrary production-data migration, and production-cloud parity require separate qualification.

---

## Risks & Mitigations

1. **Split-brain / concurrent archive-head overwrite**:
   - *Risk*: `One replica` or `Recreate` rollout is not fencing. Force-deleting a `Terminating` Pod on an unreachable node lets a replacement `goauthy-0` Pod start with an empty `DataDir` and write concurrently to the same `local/v1` prefix.
   - *Mitigation*: Do not force-delete Pods without node-level fencing until object-store writer-epoch fencing is implemented.
2. **Periodic GC vs. Issue #105**:
   - *Risk*: `standalone` (`Local: false`) keeps periodic GC disabled (`0`) because Issue #105 remains open, accepting unbounded object-store growth. Conversely, `standalone-local` (`Local: true`) unconditionally enables Rhiza's default `1h` / `24h` / `3`-snapshot GC in `internal/storage/config.go`, even though periodic Local GC has not been independently qualified under concurrent init/recovery.
   - *Mitigation*: Track Issue #105 and avoid concurrent maintenance writers during recovery until Local-mode periodic GC is qualified.
3. **`standalone-local` DR single point of failure**:
   - *Risk*: Because `goauthy-backup` is rejected and byte-only object copies that strip SDK object version metadata fail recovery, the live `local/v1` object-store prefix is a single point of failure.
   - *Mitigation*: Use version-preserving object-store replication/snapshots or retain `standalone` (`Local: false`) if `goauthy-backup` (`age` + Ed25519) is required ([docs/backup-operator.md](backup-operator.md)).
4. **Silent greenfield initialization on prefix typo**:
   - *Risk*: On Pod replacement (`emptyDir` absent), a typo in `GOAUTHY_RHIZA_OBJECT_STORE_PREFIX` / `BUCKET` or an empty prefix silently initializes a blank IdP.
   - *Mitigation*: Validate prefix/bucket configuration via external inventory and `goauthy config check` before rollout.
5. **Init timeout and recovery retry hazard**:
   - *Risk*: Recovery that exceeds `GOAUTHY_RHIZA_STARTUP_TIMEOUT` can fail initialization and cause repeated container restarts. A timed-out recovery may leave a partial `DataDir` that must be handled safely on retry.
   - *Mitigation*: Size the timeout for measured recovery duration and verify partial-`DataDir` retry behavior for the deployment.
6. **`1Gi` `emptyDir` eviction & `before-ack` tail latency**:
   - *Risk*: `deploy/standalone-local` bounds `emptyDir` to `1Gi` (covering SQLite DB, WAL, downloaded checkpoint, and journal install copies); exceeding `1Gi` triggers kubelet eviction into a fresh `emptyDir`. Synchronous `before-ack` writes also tie auth write latency/availability directly to object-store health.
   - *Mitigation*: Monitor `emptyDir` usage and object-store latency; ensure `SQLITE_TMPDIR` and checkpoint sizes stay well below `1Gi`.

---

## Historical Baselines & Evidence References

- **Kubernetes deployment & fixtures**: Current Kustomize overlays live in [`deploy/standalone`](../deploy/standalone/README.md) (`Local: false`) and [`deploy/standalone-local`](../deploy/standalone-local/README.md) (`Local: true`), both using **VersityGW** as the local Kubernetes S3 fixture (historical 2026-09 `v0.12.3` E2E runs used MinIO).
- **Backup & scheduling contracts**: Offline `age`/Ed25519 backup/restore is specified in [docs/backup-operator.md](backup-operator.md) and scheduled KV-lease backups in [docs/backup-scheduling.md](backup-scheduling.md).
- **Historical qualification ledger**: Earlier Rhiza `v0.21.2` (`8acb6da35a4c6fc83fa14ecec2fe2b64370fa4bd`), `v0.21.1`, `v0.19.0`, and `v0.12.3` (schema 86/87 Kind/MinIO crash, corruption, and `tc` partition) runs are recorded in [docs/status.md](status.md) and do not qualify `v0.28.0`.
