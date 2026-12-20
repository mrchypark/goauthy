# Offline Local migration from GoAuthy v0.4.0

Use this procedure only for standalone-local, schema 127, Rhiza v0.30.3
(format 2) to v0.42.0 (format 3), using the `goauthy-migrate` binary shipped
with the GoAuthy `v0.6.0` release (before schema v128–v135). Never point a
format 3 server or init container at a format 2 archive. This procedure does
not migrate an HA cluster, an operator deployment, or a different application
schema.

## Prepare

1. Rehearse on an isolated copy. Stop all writers and automatic restarts.
   Preserve the original database, archive versions, metadata, configuration,
   and secrets together. Use a working copy with the original path and archive
   binding. Opening a Local store can update engine metadata.
2. Drain email, SCIM, notification and logout queues. Reconcile pending work
   before cutover. The [policy](../cmd/goauthy-migrate/policy.go) excludes
   these deliveries, browser sessions, OAuth token records, temporary grants,
   and authentication challenges. Users must sign in again. Previously issued
   JWTs can still validate offline until expiry. Application KV data is copied
   as stored. Account locks, users, password hashes, credentials, signing keys,
   roles and audit records are retained.
3. Keep the issuer, active key ID, complete master key directory and external
   secrets (including HMAC keys) unchanged. The encrypted header binds
   GOAUTHY_ISSUER, GOAUTHY_ACTIVE_MASTER_KEY_ID and GOAUTHY_MASTER_KEY_DIR
   contents to the export. This detects differences between environments.
   It cannot establish that the source keys are correct.
4. Build from this checkout. Keep both executables together in a private
   directory. Run age-keygen on a trusted host. Only the recipient file is
   needed on the export host.

```sh
umask 077
scripts/build-goauthy-migrate.sh ./migration-bin
age-keygen -o identity.txt
age-keygen -y identity.txt > recipients.txt
```

## Transfer

Load the original standalone-local environment for the isolated source.
Set GOAUTHY_DATA_DIR to an absolute path. Supply the original node and
cluster IDs and a dedicated object prefix. Use an existing recovered store
with local-backup.json. For filesystem fixtures only, set
GOAUTHY_RHIZA_OBJECT_STORE_PROVIDER=filesystem and
GOAUTHY_RHIZA_OBJECT_STORE_DIR to the absolute archive directory.
Keep the bundle and keys outside all data and archive directories.

```sh
./migration-bin/goauthy-migrate inspect
./migration-bin/goauthy-migrate export --output transfer.age --key-file recipients.txt
```

Transfer the printed SHA-256 through a trusted channel. Set DIGEST to the
64 hex characters. Load the target environment. Preserve GOAUTHY_NODE_ID and the DCR trust configuration. The encrypted header checks the node ID before creating the target. Reserve exclusive access to a
new object prefix and a new data path. Their parents must already exist.
For filesystem fixtures the archive directory must also be absent.

```sh
./migration-bin/goauthy-migrate import --input transfer.age --key-file identity.txt --sha256 "$DIGEST"
./migration-bin/goauthy-migrate verify --input transfer.age --key-file identity.txt --sha256 "$DIGEST"
```

Import authenticates the bundle before creating the target, initializes a
fresh schema, then closes and reopens the store for comparison. Verify before
starting writers. Each query reads a complete table. Rehearse with realistic
sizes to check memory, engine limits and downtime. The transfer does not
preserve internal receipts, SQL sequence high-water marks or custom tables.

If any operation fails, quarantine the target and retry with new paths.
Before directing traffic, test sign-in, token issuance, service clients and
recovery on a disposable copy. Roll back to the original binary and untouched
backup before allowing new writes. After cutover, reconcile new writes before
any rollback. Protect or destroy the bundle and private identity according to
your backup policy.

Run `sh scripts/test-logical-migration.sh` for the synthetic filesystem test.
This test does not establish cloud archive or HA compatibility.
