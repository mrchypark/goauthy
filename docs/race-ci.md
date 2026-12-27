# Race CI

The required check stays named `Race tests`. It reports full execution, verified reuse, or that the configured triggers did not request race coverage. A failed or cancelled plan, shard, or race integration cannot produce a passing full result.

## Coverage

Full race runs when the PR title, commit message, or label requests `[race]`/`race`, or when manual dispatch requests it. A change to Rhiza or LatticeDB Go also requests full coverage automatically. An unavailable comparison base on a push or PR requests coverage. Manual race dispatch always executes the tests.

Four runners share the packages in `.github/race-shards.tsv`. Shard 4 runs only `./cmd/goauthy` so other packages do not compete with its browser and local OIDC servers. Each validates the complete manifest against `go list ./...` before selecting its shard. Missing, unknown, or duplicated packages fail validation. Add new packages to the manifest. Slow packages run first within each shard. The initial weights come from [CI run 47512090598](https://github.com/mrchypark/goauthy/actions/runs/47512090598); they are scheduling estimates, not a guarantee of elapsed time.

Each shard runs `go test -tags=s3,gcs -json -race -short -timeout=90m`. JSON timing artifacts retain package and individual test results for 14 days. Full unit CI does not use `-short`.

The serial authorization-interaction scaling test uses 64 live rows, expired-row counts 0, 32 and 33, and one sample in short mode. Its assertions remain active. Normal unit tests retain 2,048 live rows, the 0/32/256/2048 expired-row matrix and five samples. Concurrent session and single-consumer tests retain their original contention.

Two additional race integrations remain separate and required for a full run: Local S3 init recovery and registered-refresh shutdown with `goauthy_integration`.

## Reuse

Only a successful full race run can publish reusable evidence. A reused result does not publish a new full-run proof. The planner checks the repository, run and attempt, ancestor head commit, tested source tree and runtime configuration. Go files, modules, embedded assets, the CI workflow, package manifest and race scripts remain in the source fingerprint.

The initial exclusion list contains only:

- `scripts/test-container-startup.sh`
- `scripts/test-container-startup-test.sh`
- `.github/workflows/publish.yml`

Markdown remains in the fingerprint because it could later become a test or embedded runtime input. When race coverage is requested, any other source or configuration change prevents reuse and requires a new full run. Missing, expired, malformed or inaccessible evidence falls back to full execution. A newer failed ancestor CI run also blocks reuse of an older successful proof. The summary names the source run and SHA when evidence is reused; it does not claim that the current SHA reran race tests.

This policy does not bypass the publisher's requirement for successful CI on the exact `main` SHA. It changes how the required race check establishes its result.

## Local controls

```sh
sh scripts/test-race-shards.sh
sh scripts/test-race-result.sh
python3 -B scripts/test-race-evidence.py
sh scripts/race-shards.sh 1
```

After changing orchestration, run a real full CI candidate before accepting its evidence. Compare observed timings before claiming a speed improvement.
