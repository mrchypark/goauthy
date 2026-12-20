#!/bin/sh
# Synthetic logical migration release test. It never reads an existing store.
set -eu
umask 077

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/goauthy-logical-migration.XXXXXX")
cleanup() {
	status=$?
	trap - 0 1 2 15
	rm -rf "$work"
	exit "$status"
}
trap cleanup 0
trap 'exit 130' 2
trap 'exit 143' 1 15

cd "$root"
schema_ver=$(awk '/^const schemaVersion = /{print $4; exit}' internal/storage/migrate.go)
if [ "$schema_ver" != "127" ]; then
	echo "SKIP: historical schema-127 logical migration (v0.30.3 -> v0.42.0) is frozen at GoAuthy v0.6.0; current schema is ${schema_ver}"
	exit 0
fi
export GOENV=off GOWORK=off GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
export GOPRIVATE='' GONOSUMDB='' GONOPROXY=''

mkdir "$work/bin" "$work/keys" "$work/master-keys" "$work/source-parent" "$work/target-parent" "$work/rejected-parent" "$work/occupied-parent"
# This is a synthetic 32-byte raw-base64url master key, never a deployment key.
printf '%s\n' 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' >"$work/master-keys/fixture-1"
chmod 600 "$work/master-keys/fixture-1"

scripts/build-goauthy-migrate.sh "$work/bin"
[ -x "$work/bin/goauthy-migrate" ]
[ -x "$work/bin/goauthy-migrate-v2" ]
[ -f "$work/bin/v2.mod" ]
[ -f "$work/bin/v2.sum" ]

go test -mod=mod -modfile="$work/bin/v2.mod" -c -o "$work/fixture-v2" ./cmd/goauthy-migrate
go test -mod=readonly -c -o "$work/fixture-current" ./cmd/goauthy-migrate

common_env() {
	env \
		GOAUTHY_RHIZA_PROFILE=standalone-local \
		GOAUTHY_RHIZA_OBJECT_STORE_PROVIDER=filesystem \
		GOAUTHY_MASTER_KEY_DIR="$work/master-keys" \
		GOAUTHY_ACTIVE_MASTER_KEY_ID=fixture-1 \
		GOAUTHY_ISSUER=https://logical-migration.example.test \
		"$@"
}
source_env() {
	common_env \
		GOAUTHY_RHIZA_OBJECT_STORE_DIR="$work/source-parent/objects" \
		GOAUTHY_RHIZA_OBJECT_STORE_PREFIX=source \
		GOAUTHY_NODE_ID=logical-source \
		GOAUTHY_CLUSTER_ID=logical-source \
		GOAUTHY_DATA_DIR="$work/source-parent/data" \
		"$@"
}
target_env() {
	common_env \
		GOAUTHY_RHIZA_OBJECT_STORE_DIR="$work/target-parent/objects" \
		GOAUTHY_RHIZA_OBJECT_STORE_PREFIX=target \
		GOAUTHY_NODE_ID=logical-source \
		GOAUTHY_CLUSTER_ID=logical-target \
		GOAUTHY_DATA_DIR="$work/target-parent/data" \
		"$@"
}
rejected_env() {
	common_env \
		GOAUTHY_RHIZA_OBJECT_STORE_DIR="$work/rejected-parent/objects" \
		GOAUTHY_RHIZA_OBJECT_STORE_PREFIX=rejected \
		GOAUTHY_NODE_ID=logical-rejected \
		GOAUTHY_CLUSTER_ID=logical-rejected \
		GOAUTHY_DATA_DIR="$work/rejected-parent/data" \
		"$@"
}
occupied_env() {
	common_env \
		GOAUTHY_RHIZA_OBJECT_STORE_DIR="$work/occupied-parent/objects" \
		GOAUTHY_RHIZA_OBJECT_STORE_PREFIX=occupied \
		GOAUTHY_NODE_ID=logical-source \
		GOAUTHY_CLUSTER_ID=logical-occupied \
		GOAUTHY_DATA_DIR="$work/occupied-parent/data" \
		"$@"
}

# Every data and filesystem-object target starts absent; only its parent exists.
[ ! -e "$work/source-parent/data" ] && [ ! -e "$work/source-parent/objects" ]
[ ! -e "$work/target-parent/data" ] && [ ! -e "$work/target-parent/objects" ]

source_env GOAUTHY_LOGICAL_MIGRATION_FIXTURE_PHASE=seed GOAUTHY_LOGICAL_MIGRATION_KEY_DIR="$work/keys" "$work/fixture-v2" -test.run='^TestLogicalMigrationFixture$' -test.v
source_env GOAUTHY_LOGICAL_MIGRATION_FIXTURE_PHASE=verify "$work/fixture-v2" -test.run='^TestLogicalMigrationFixture$' -test.v
source_env GOAUTHY_LOGICAL_MIGRATION_FIXTURE_PHASE=reject-binding "$work/fixture-v2" -test.run='^TestLogicalMigrationFixture$' -test.v
source_env GOAUTHY_LOGICAL_MIGRATION_FIXTURE_PHASE=verify "$work/fixture-v2" -test.run='^TestLogicalMigrationFixture$' -test.v
source_env GOAUTHY_LOGICAL_MIGRATION_FIXTURE_PHASE=reject-format "$work/fixture-current" -test.run='^TestLogicalMigrationFixture$' -test.v
source_env "$work/bin/goauthy-migrate" inspect

bundle="$work/migration.age"
digest=$(source_env "$work/bin/goauthy-migrate" export --output "$bundle" --key-file "$work/keys/recipients.txt" | sed -n 's/^sha256=//p')
case "$digest" in
	????????????????????????????????????????????????????????????????) ;;
	*) echo 'export did not emit one SHA-256 digest' >&2; exit 1 ;;
esac
[ -f "$bundle" ]

# A bad digest must fail before a fresh target is initialized.
case "$digest" in
	*0) bad_digest="${digest%?}1" ;;
	*) bad_digest="${digest%?}0" ;;
esac
if rejected_env "$work/bin/goauthy-migrate" import --input "$bundle" --key-file "$work/keys/identities.txt" --sha256 "$bad_digest"; then
	echo 'import accepted an incorrect SHA-256' >&2
	exit 1
fi
[ ! -e "$work/rejected-parent/data" ] && [ ! -e "$work/rejected-parent/objects" ]

if rejected_env "$work/bin/goauthy-migrate" import --input "$bundle" --key-file "$work/keys/identities.txt" --sha256 "$digest"; then
 echo "import accepted a different node ID" >&2
 exit 1
fi
[ ! -e "$work/rejected-parent/data" ] && [ ! -e "$work/rejected-parent/objects" ]

# Import refuses a target that is not fresh.
mkdir "$work/occupied-parent/data"
if occupied_env "$work/bin/goauthy-migrate" import --input "$bundle" --key-file "$work/keys/identities.txt" --sha256 "$digest"; then
	echo 'import accepted an existing target DataDir' >&2
	exit 1
fi

target_env "$work/bin/goauthy-migrate" import --input "$bundle" --key-file "$work/keys/identities.txt" --sha256 "$digest"
target_env "$work/bin/goauthy-migrate" verify --input "$bundle" --key-file "$work/keys/identities.txt" --sha256 "$digest"
target_env GOAUTHY_LOGICAL_MIGRATION_FIXTURE_PHASE=verify "$work/fixture-current" -test.run='^TestLogicalMigrationFixture$' -test.v

echo 'PASS: synthetic v0.30.3 logical export/import verified authentication, profile continuity, encrypted bundle integrity, and fresh-target rejection'
