# Managed HA identity and transition: validation design

Status: design and test plan, not an implemented or proven migration. Scope is
this worktree with public `github.com/mrchypark/rhiza v0.27.6`. No operator
should use this as a production repair procedure.

## Current boundaries

- `cmd/goauthy/main.go` currently opens `rhiza.Open` with the application
  configuration. `cmd/goauthy/managed_startup.go` prepares a managed bootstrap
  request and `internal/managedha` provides an adapter and fixtures; these do
  not establish that the main server uses the managed host.
- Rhiza v0.27.6 `pkg/managedsql/host.go` verifies that the runtime node ID
  corresponds to the actual Pod UID. Its public managed replacement APIs plan
  and perform a voter replacement. A Pod name, a process boot ID and a voter
  WAL identity are different identities; do not substitute one for another.
- GoAuthy's `rhizaMemberIDs` derives a fixed list from `appConfig.Rhiza`.
  The DCR startup and readiness checks use that list; the retirement HTTP
  handler copies its list at construction, and the worker uses the configured
  node ID. A managed replacement therefore needs an authoritative mapping and
  lifecycle integration, not a guessed or static Pod-name list.
- `EnsureDCRSoftwareStatementTrust` only inserts the initial digest pair or
  accepts an identical pair. A changed topology fails closed. A retirement
  epoch records an exact one- or three-member set; an attestation from outside
  it is rejected. Existing DCR response-envelope writes have a master-key
  fence, separately from the DCR software-statement trust topology check.
- `internal/managedha.Database.ResolveExecute` deliberately leaves the result
  unknown; `migrationRequestStatus` currently accepts only `*rhiza.DB`.
  A successful fresh-schema replay is not evidence that an interrupted
  migration or an unknown commit is recoverable through the managed adapter.

## Required safety contract

Use authoritative, current managed membership with cluster/generation, config
identity, voter IDs and WAL identities bound to a specific completed repair;
verify which public v0.27.6 evidence can actually be read and authenticated
before implementation. Never treat desired replica count, a bootstrap list,
Kubernetes Pod names, or a response timeout as proof of committed membership.
The old writer must be stopped or independently fenced before a replacement
can serve. When evidence is absent or inconsistent, keep affected application
operations closed and retain all data and keys.

A transition needs a durable application record with a unique transition ID,
old and final membership digests, the unchanged DCR policy digest, exact
repair/config evidence and an explicit phase. Each state-changing SQL request
must have a stable ID bound to its exact immutable statements and arguments.
CAS predicates must include the expected prior phase and all relevant digests;
a conflicting transition must fail. Authorization for an operator action must
be checked inside the same mutation, as with guarded retirement actions.

The following is a candidate protocol, conditional on proving the gate below:

1. Establish an exclusive, durable maintenance gate before Rhiza membership
   changes. Close DCR registration and retirement prepare/fence/ready/abort,
   as well as any other path that could violate the invariant. Drain in-flight
   operations or fence their commits in the same replicated transaction. Keep
   this gate closed across process crashes, retries and network partitions.
2. Record the exact old membership, proposed final membership, policy digest,
   current retirement epoch/state and authenticated repair intent. Reject a
   second transition or a policy change. For an active retirement, the safest
   initial implementation is to refuse the transition; do not discard or
   rewrite attestations or weaken an existing writer fence.
3. Execute the authorized Rhiza repair using its supported public flow. Treat
   intermediate add/remove membership as maintenance, not a valid final
   three-member topology. Reconcile the same repair after a crash and verify
   committed final voter identities and WAL bindings. Never start an empty
   replacement as the old voter or manually edit its identity/WAL.
4. While the gate remains closed, compare the final authoritative evidence to
   the intent. Atomically CAS the old DCR topology digest to the final digest
   without changing its policy digest, and persist the completion evidence and
   phase. Retirement handlers and workers must obtain the verified current
   membership and correct local managed voter ID, not cached startup values.
   Resume only when all serving instances have acknowledged the matching
   configuration and old instances are fenced. Keep writer admission and every
   envelope fence effective throughout.
5. Reopen the gate with an authenticated, idempotent CAS after verifying the
   final state. A crash before or after any write resumes from durable evidence;
   an unknown outcome stays closed until the exact original is safely resolved.

**Feasibility gate:** a replicated GoAuthy SQL gate alone cannot prevent an
independent Rhiza operator from changing membership, and a readiness check alone
cannot fence already in-flight writes. The design requires a demonstrated
exclusive control boundary tying every membership change to this gate, plus
commit-time fencing of affected application writes. If the public APIs and
operator do not provide that boundary, this protocol is not safe to implement
as described. No automatic topology rewrite, key removal, or forced recovery is
justified by this document.

## Crash and validation matrix

Use only disposable fixtures and pinned dependencies. For each case, record
source revision **and dirty diff**, Go version, module checksum, commands,
fixture image digest, and isolated endpoints. Preserve sanitized test output;
never record credentials or key material. Assert cleanup of resources created
by the test, even after failure. The existing `scripts/test-ha-voter-safety.sh`
tests embedded Rhiza with an isolated S3 emulator, not managed replacement or
GCS/Azure. The in-memory managed host fixture is not a production object store
or Kubernetes operator.

| Injection / scenario | Required observation |
| --- | --- |
| Empty data directory presented as an already registered voter | Explicit refusal; original voter identity and WAL unchanged; preserved original can recover. |
| Restart same Pod with its persisted WAL; replacement Pod with new UID | Verify exact voter/Pod/WAL bindings and reject identity substitution or stale repair evidence. |
| Gate commit before response; before and after repair ADD and REMOVE; before/after DCR CAS; before/after gate reopen | Kill the responsible process at each boundary, restart it, and prove convergence or closed state; no old/new mixed serving window. Repeat with quorum unavailable and restored. |
| DCR create races gate closure and topology change | Either the authorized old operation committed before the fence or it fails; no stale-policy registration commits after the fence. Verify token/auth rejection and unchanged secret handling. |
| Retirement in prepared, fenced, ready and aborted states during replacement | Active states cannot silently change membership or erase evidence; no old-key write after fence; no ready/removal without all required current evidence. Include restart and a stale boot attestation. |
| Conflicting repair, digest, Pod UID, WAL identity, authorization or API-key revocation | Reject without advancing the phase or mutating the DCR/retirement state. Verify authorization at commit, including revoked credentials. |
| Unknown SQL commit at each migration or transition boundary | Resolve the exact original only when the public contract proves its identity; otherwise remain unavailable. Check both actually committed and not committed cases; never reuse an ID with different payload. |
| Full three-member managed replacement with live app | Compare observed old/intermediate/final memberships to durable records; check DCR authorization and writer fences before, during and after; verify independent process crashes and cleanup. |

Run the existing focused checks from the repository root:

```sh
go list -m github.com/mrchypark/rhiza
go test -mod=readonly -count=1 ./internal/managedha -run 'TestEnvelopeWriteKeepsFenceThroughManagedBoundary|TestManagedHostFreshMigration' -timeout 150s
go test -mod=readonly -count=1 ./internal/dcr -run '^TestResponseEnvelopeWritersRespectRetirementFence$' -timeout 90s
```

These commands check a managed adapter fence shape, fresh migration replay and
standalone DCR envelope fencing. They do **not** execute the transition matrix,
prove real-provider parity, or certify crash-safe migration. The missing managed
replacement fixture and crash injection must be implemented before making those
claims.
