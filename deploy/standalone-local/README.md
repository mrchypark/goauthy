# GoAuthy standalone-local Kubernetes profile

## Overview
Kustomize overlay on [`../standalone`](../standalone/README.md) that configures GoAuthy with `GOAUTHY_RHIZA_PROFILE=standalone-local` (`Local: true` local-archive contract). It replaces the init container with `restore-local-archive` (`/goauthy-rhiza-init`), sharing `/var/lib/goauthy` (`emptyDir` 1Gi) and `/tmp` with the main `goauthy` container against the S3-compatible VersityGW fixture.

## Interface
- `kustomization.yaml` — Kustomize overlay referencing `../standalone` and applying `statefulset-patch.yaml`.
- `statefulset-patch.yaml` — Patches `StatefulSet/goauthy` (namespace `goauthy`, 1 replica) with `restore-local-archive` init container (`/goauthy-rhiza-init`) and sets `GOAUTHY_RHIZA_PROFILE=standalone-local`, `GOAUTHY_RHIZA_OBJECT_STORE_PROVIDER=s3`, `GOAUTHY_RHIZA_OBJECT_STORE_PREFIX=goauthy-local`, `GOAUTHY_RHIZA_OBJECT_STORE_ENDPOINT=versity.goauthy.svc.cluster.local:9000`, `GOAUTHY_RHIZA_OBJECT_STORE_BUCKET=rhiza`, `GOAUTHY_RHIZA_OBJECT_STORE_REGION=us-east-1`, and `goauthy-secrets` S3 credentials.
- `test.sh` — Offline manifest validation script using `kustomize` and `yq`.

## Invariants
- `StatefulSet/goauthy` has `replicas: 1`, zero `volumeClaimTemplates`, `emptyDir.sizeLimit: 1Gi` for `data`, and a single init container `restore-local-archive` running `/goauthy-rhiza-init` with no args, `runAsUser: 65532`, and `readOnlyRootFilesystem: true`.
- `restore-local-archive` and `goauthy` must share the exact same container `image`, `data` and `sqlite-tmp` volume mounts, and identity/storage env vars (`SQLITE_TMPDIR`, `GOAUTHY_RHIZA_PROFILE`, `GOAUTHY_CLUSTER_ID`, `GOAUTHY_NODE_ID`, `GOAUTHY_DATA_DIR`, `GOAUTHY_RHIZA_REQUIRE_OBJECT_STORE`, and `GOAUTHY_RHIZA_OBJECT_STORE_*`).
- Must not retain peer/cluster env vars (`GOAUTHY_RHIZA_MEMBERS`, `GOAUTHY_RHIZA_PEER_ADDR`, `GOAUTHY_RHIZA_ADMIN_TOKEN`), `peer` ports, operator/CRD resources (`RhizaCluster`, `CustomResourceDefinition`), or obsolete `--staging-dir`/`--mode=` flags.
- The default Local S3 durability is `before-ack`. It does not return a successful mutation response until the archive contains the mutation.
- This overlay intentionally keeps that `before-ack` default. It does not set the async variables or change `terminationGracePeriodSeconds`.
- Async archival is an explicit S3-only option. Set `GOAUTHY_RHIZA_OBJECT_STORE_DURABILITY=async`. You can set `GOAUTHY_RHIZA_OBJECT_STORE_SYNC_INTERVAL` from `1s` through `24h`. The default async interval is `1s`.
- `GOAUTHY_RHIZA_OBJECT_STORE_BATCH_DELAY` is accepted from `0` through `1s` and defaults to `0` (disabled). It coalesces concurrent before-ack publications and adds the configured delay to each barrier.
- The restore init container accepts the same async environment but completes recovery with `before-ack`; only the running application publishes asynchronously.
- Do not set the async variables for GCS, standalone, cluster, or managed deployments. GoAuthy rejects them.
- Keep exactly one writer for this archive prefix. Async does not change this rule.

## Async Local S3

Use async only when lower write latency is more important than remote durability for each successful response.

```sh
GOAUTHY_RHIZA_PROFILE=standalone-local
GOAUTHY_RHIZA_OBJECT_STORE_PROVIDER=s3
GOAUTHY_RHIZA_OBJECT_STORE_DURABILITY=async
GOAUTHY_RHIZA_OBJECT_STORE_SYNC_INTERVAL=1s
```

For an async deployment, set `StatefulSet.spec.template.spec.terminationGracePeriodSeconds` to at least `120`. The normal overlay values remain unchanged because it uses `before-ack`.

An async success response confirms the local `GOAUTHY_DATA_DIR`. It does not confirm that S3 contains the change. If the process or node fails, or the `emptyDir` is lost, before the next successful archive sync, the recovered archive can lack acknowledged session, token-revocation, credential, and other authentication writes. An interval does not guarantee an RPO during an S3 outage.

## Side Effects
- `test.sh` creates a temporary file via `mktemp` and removes it on `EXIT`/`HUP`/`INT`/`TERM`.
- Applying the overlay via `kubectl apply -k deploy/standalone-local` mutates Kubernetes resources in namespace `goauthy`.

## Verification
- Run: `./deploy/standalone-local/test.sh`
