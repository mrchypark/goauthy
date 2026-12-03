package storage

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrchypark/rhiza"
)

func TestDCRSoftwareStatementTrustFencesExactTopologies(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "trust-fence", DataDir: testDatabaseDir(t, "trust-fence")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	digest := testDCRTrustDigest("policy-a")
	if err := EnsureDCRSoftwareStatementTrust(ctx, db, digest, []string{"node-0"}); err != nil {
		t.Fatal(err)
	}
	if err := CheckDCRSoftwareStatementTrust(ctx, db, digest, []string{"node-0"}); err != nil {
		t.Fatal(err)
	}
	if err := CheckDCRSoftwareStatementTrust(ctx, db, digest, []string{"node-1"}); !errors.Is(err, ErrDCRSoftwareStatementTrustMismatch) {
		t.Fatalf("topology mismatch err=%v", err)
	}
	if err := EnsureDCRSoftwareStatementTrust(ctx, db, testDCRTrustDigest("policy-b"), []string{"node-0"}); !errors.Is(err, ErrDCRSoftwareStatementTrustMismatch) {
		t.Fatalf("policy mismatch err=%v", err)
	}

	clusterDB, err := rhiza.Open(ctx, rhiza.Config{NodeID: "trust-cluster", DataDir: testDatabaseDir(t, "trust-cluster")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = clusterDB.Close() })
	if err := Migrate(ctx, clusterDB); err != nil {
		t.Fatal(err)
	}
	members := []string{"node-2", "node-0", "node-1"}
	if err := EnsureDCRSoftwareStatementTrust(ctx, clusterDB, digest, members); err != nil {
		t.Fatal(err)
	}
	if err := CheckDCRSoftwareStatementTrust(ctx, clusterDB, digest, []string{"node-0", "node-1", "node-2"}); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDCRSoftwareStatementTrust(ctx, clusterDB, digest, []string{"node-0", "node-1", "replacement"}); !errors.Is(err, ErrDCRSoftwareStatementTrustMismatch) {
		t.Fatalf("replacement changed trust topology: %v", err)
	}
	if err := CheckDCRSoftwareStatementTrust(ctx, clusterDB, digest, members); err != nil {
		t.Fatalf("original trust topology changed: %v", err)
	}
	for _, invalid := range [][]string{{}, {"node-0", "node-0"}, {"node-0", "node-1"}, {"node-0", "node-1", "node-2", "node-3"}} {
		if err := EnsureDCRSoftwareStatementTrust(ctx, clusterDB, digest, invalid); err == nil {
			t.Fatalf("invalid topology accepted: %v", invalid)
		}
	}
}

func testDCRTrustDigest(value string) string {
	digest := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func TestManagedDCRSoftwareStatementTrustLifecycleAndTransitions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "managed-trust", DataDir: testDatabaseDir(t, "managed-trust")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}

	n0 := testManagedNodeID("pod-0")
	n0b := testManagedNodeID("pod-0b")
	n1 := testManagedNodeID("pod-1")
	n2 := testManagedNodeID("pod-2")
	n3 := testManagedNodeID("pod-3")
	policyA := testDCRTrustDigest("policy-a")
	policyB := testDCRTrustDigest("policy-b")

	var mu sync.Mutex
	current := MembershipSnapshot{
		Managed:     true,
		LocalNodeID: n0,
		MemberIDs:   []string{n2, n0, n1},
		Generation:  1,
	}
	provider := MembershipProviderFunc(func(context.Context) (MembershipSnapshot, error) {
		mu.Lock()
		defer mu.Unlock()
		return current, nil
	})
	setSnapshot := func(s MembershipSnapshot) {
		mu.Lock()
		defer mu.Unlock()
		current = s
	}

	if err := EnsureDCRSoftwareStatementTrustForMembership(ctx, db, policyA, provider); err != nil {
		t.Fatalf("initial managed ensure: %v", err)
	}
	if err := CheckDCRSoftwareStatementTrustForMembership(ctx, db, policyA, provider); err != nil {
		t.Fatalf("initial managed check: %v", err)
	}
	// Order-independent check from another member.
	if err := CheckDCRSoftwareStatementTrustForSnapshot(ctx, db, policyA, MembershipSnapshot{
		Managed:     true,
		LocalNodeID: n1,
		MemberIDs:   []string{n0, n1, n2},
	}); err != nil {
		t.Fatalf("peer check: %v", err)
	}
	// Removed/non-member local node must fail closed.
	if err := CheckDCRSoftwareStatementTrustForSnapshot(ctx, db, policyA, MembershipSnapshot{
		Managed:     true,
		LocalNodeID: n0b,
		MemberIDs:   []string{n0, n1, n2},
	}); !errors.Is(err, ErrManagedMembershipInvalid) {
		t.Fatalf("non-member check err=%v", err)
	}
	// config_digest is strictly immutable.
	if err := EnsureDCRSoftwareStatementTrustForMembership(ctx, db, policyB, provider); !errors.Is(err, ErrDCRSoftwareStatementTrustMismatch) {
		t.Fatalf("config change same topology err=%v", err)
	}

	// Intermediate 4-member ADD+old repair state (TransitionActive=true) must fail closed on both Ensure and Check.
	setSnapshot(MembershipSnapshot{
		Managed:          true,
		LocalNodeID:      n0,
		MemberIDs:        []string{n0, n1, n2, n0b},
		Generation:       2,
		TransitionActive: true,
	})
	if err := EnsureDCRSoftwareStatementTrustForMembership(ctx, db, policyA, provider); !errors.Is(err, ErrManagedMembershipTransitionActive) {
		t.Fatalf("transition active ensure err=%v", err)
	}
	if err := CheckDCRSoftwareStatementTrustForMembership(ctx, db, policyA, provider); !errors.Is(err, ErrManagedMembershipTransitionActive) {
		t.Fatalf("transition active check err=%v", err)
	}

	// Completed replacement [n0b, n1, n2] updates topology_digest while keeping config_digest immutable.
	setSnapshot(MembershipSnapshot{
		Managed:     true,
		LocalNodeID: n0b,
		MemberIDs:   []string{n0b, n1, n2},
		Generation:  3,
	})
	if err := EnsureDCRSoftwareStatementTrustForSnapshot(ctx, db, policyB, MembershipSnapshot{
		Managed:     true,
		LocalNodeID: n0b,
		MemberIDs:   []string{n0b, n1, n2},
	}); !errors.Is(err, ErrDCRSoftwareStatementTrustMismatch) {
		t.Fatalf("config change during topology transition err=%v", err)
	}
	if err := EnsureDCRSoftwareStatementTrustForMembership(ctx, db, policyA, provider); err != nil {
		t.Fatalf("replacement ensure: %v", err)
	}
	if err := CheckDCRSoftwareStatementTrustForMembership(ctx, db, policyA, provider); err != nil {
		t.Fatalf("replacement check: %v", err)
	}
	// Stale pre-replacement topology is now rejected.
	if err := CheckDCRSoftwareStatementTrustForSnapshot(ctx, db, policyA, MembershipSnapshot{
		Managed:     true,
		LocalNodeID: n0,
		MemberIDs:   []string{n0, n1, n2},
	}); !errors.Is(err, ErrDCRSoftwareStatementTrustMismatch) {
		t.Fatalf("stale topology check err=%v", err)
	}

	// Scale up (3 -> 4), scale down (4 -> 3), and round-trip back to [n0, n1, n2].
	for _, nextMembers := range [][]string{
		{n0b, n1, n2, n3},
		{n0b, n1, n2},
		{n0, n1, n2},
	} {
		setSnapshot(MembershipSnapshot{
			Managed:     true,
			LocalNodeID: nextMembers[0],
			MemberIDs:   nextMembers,
		})
		if err := EnsureDCRSoftwareStatementTrustForMembership(ctx, db, policyA, provider); err != nil {
			t.Fatalf("transition to %v: %v", nextMembers, err)
		}
		if err := CheckDCRSoftwareStatementTrustForMembership(ctx, db, policyA, provider); err != nil {
			t.Fatalf("check after transition to %v: %v", nextMembers, err)
		}
	}

	// Embedded snapshot mode (Managed=false) still rejects topology mutation.
	if err := EnsureDCRSoftwareStatementTrustForSnapshot(ctx, db, policyA, MembershipSnapshot{
		Managed:   false,
		MemberIDs: []string{"node-0", "node-1", "node-2"},
	}); !errors.Is(err, ErrDCRSoftwareStatementTrustMismatch) {
		t.Fatalf("embedded snapshot mutated managed topology err=%v", err)
	}
}

type commitUnknownCASDatabase struct {
	Database
}

func (d commitUnknownCASDatabase) Execute(ctx context.Context, req rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	for _, stmt := range req.Statements {
		if strings.Contains(stmt.SQL, "UPDATE dcr_software_statement_trust") && strings.Contains(stmt.SQL, "SET topology_digest=?") {
			return rhiza.ExecuteResponse{}, rhiza.ErrCommitUnknown
		}
	}
	return d.Database.Execute(ctx, req)
}

func TestManagedDCRSoftwareStatementTrustRespectsRetirementBarrierAndCommitUnknown(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "managed-trust-fence", DataDir: testDatabaseDir(t, "managed-trust-fence")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}

	n0 := testManagedNodeID("pod-0")
	n0b := testManagedNodeID("pod-0b")
	n1 := testManagedNodeID("pod-1")
	n2 := testManagedNodeID("pod-2")
	n3 := testManagedNodeID("pod-3")
	policyA := testDCRTrustDigest("policy-a")
	now := time.UnixMilli(1_800_000_000_000).UTC()

	t1 := MembershipSnapshot{Managed: true, LocalNodeID: n0, MemberIDs: []string{n0, n1, n2}}
	t2 := MembershipSnapshot{Managed: true, LocalNodeID: n0b, MemberIDs: []string{n0b, n1, n2}}
	t3 := MembershipSnapshot{Managed: true, LocalNodeID: n0b, MemberIDs: []string{n0b, n1, n2, n3}}

	// Active prepared barrier before trust row exists blocks init for differing topology, allows matching topology.
	if _, err := PrepareMasterKeyRetirementWithMembership(ctx, db, MasterKeyRetirementPrepareRequest{
		Epoch: 1, OldKeyID: "key-a", ReplacementKeyID: "key-b", PreparedAt: now,
	}, t1); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDCRSoftwareStatementTrustForSnapshot(ctx, db, policyA, t2); !errors.Is(err, ErrMasterKeyRetirementConflict) {
		t.Fatalf("init with differing active retirement err=%v", err)
	}
	if err := EnsureDCRSoftwareStatementTrustForSnapshot(ctx, db, policyA, t1); err != nil {
		t.Fatalf("init matching active retirement: %v", err)
	}
	// Steady-state ensure matching active retirement still succeeds.
	if err := EnsureDCRSoftwareStatementTrustForSnapshot(ctx, db, policyA, t1); err != nil {
		t.Fatalf("steady-state during prepared: %v", err)
	}
	// Changing topology during prepared fails with ErrMasterKeyRetirementConflict.
	if err := EnsureDCRSoftwareStatementTrustForSnapshot(ctx, db, policyA, t2); !errors.Is(err, ErrMasterKeyRetirementConflict) {
		t.Fatalf("CAS during prepared err=%v", err)
	}

	// Changing topology during fenced also fails with ErrMasterKeyRetirementConflict.
	if _, err := FenceMasterKeyRetirementWithMembership(ctx, db, 1, now.Add(time.Second), t1); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDCRSoftwareStatementTrustForSnapshot(ctx, db, policyA, t2); !errors.Is(err, ErrMasterKeyRetirementConflict) {
		t.Fatalf("CAS during fenced err=%v", err)
	}

	// Complete retirement ('ready') -> CAS to t2 is now allowed!
	for _, id := range []string{n0, n1, n2} {
		snap := MembershipSnapshot{Managed: true, LocalNodeID: id, MemberIDs: t1.MemberIDs}
		if _, err := AttestMasterKeyRetirementWithMembership(ctx, db, MasterKeyRetirementAttestationRequest{
			Epoch: 1, NodeID: id, BootID: id + "-boot", ActiveKeyID: "key-b", AttestationSequence: 1, AttestedAt: now.Add(2 * time.Second),
		}, snap); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ReadyMasterKeyRetirementWithMembership(ctx, db, 1, now.Add(3*time.Second), t1); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDCRSoftwareStatementTrustForSnapshot(ctx, db, policyA, t2); err != nil {
		t.Fatalf("CAS after ready barrier: %v", err)
	}

	// Prepare and abort epoch 2 -> CAS to t3 is allowed after 'aborted'.
	if _, err := PrepareMasterKeyRetirementWithMembership(ctx, db, MasterKeyRetirementPrepareRequest{
		Epoch: 2, OldKeyID: "key-b", ReplacementKeyID: "key-c", PreparedAt: now.Add(4 * time.Second),
	}, t2); err != nil {
		t.Fatal(err)
	}
	if _, err := AbortMasterKeyRetirementWithMembership(ctx, db, 2, now.Add(5*time.Second), t2); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDCRSoftwareStatementTrustForSnapshot(ctx, db, policyA, t3); err != nil {
		t.Fatalf("CAS after aborted barrier: %v", err)
	}

	// ErrCommitUnknown on CAS must fail closed and never be masked.
	if err := EnsureDCRSoftwareStatementTrustForSnapshot(ctx, commitUnknownCASDatabase{Database: db}, policyA, t2); !errors.Is(err, rhiza.ErrCommitUnknown) {
		t.Fatalf("commit unknown CAS err=%v", err)
	}
	if err := CheckDCRSoftwareStatementTrustForSnapshot(ctx, db, policyA, t3); err != nil {
		t.Fatalf("trust changed after failed CAS: %v", err)
	}
}
