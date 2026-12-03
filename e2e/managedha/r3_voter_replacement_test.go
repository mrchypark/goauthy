//go:build e2e

package managedha_e2e_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/managedbootstrap"
	"github.com/mrchypark/rhiza/pkg/managedsql"
	"github.com/mrchypark/rhiza/pkg/network"
	"github.com/mrchypark/rhiza/pkg/operator"
	"github.com/mrchypark/rhiza/pkg/quepaxa"
)

// T1-R3-01
func TestManagedHAR3EmptyDataDirRegisteredVoterFailsClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, true)
	fx.readyAll(t, ctx)

	if _, err := fx.hosts[0].Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "r3-seed",
		SQL:       "CREATE TABLE voter_seed (v TEXT) STRICT",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.hosts[0].Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "r3-seed-row",
		SQL:       "INSERT INTO voter_seed VALUES ('intact')",
	}); err != nil {
		t.Fatal(err)
	}

	// Stop node 0 and wipe its DataDir while preserving its original registered voter config.
	if err := fx.hosts[0].Close(); err != nil {
		t.Fatal(err)
	}
	fx.hosts[0] = nil

	emptyDir := t.TempDir()
	cfg0 := fx.configs[0]
	cfg0.Runtime.DataDir = emptyDir

	reopened, err := managedsql.Open(ctx, cfg0)
	if reopened != nil {
		_ = reopened.Close()
	}
	if !errors.Is(err, rhiza.ErrVoterStateLost) {
		t.Fatalf("empty DataDir for registered voter err=%v, want ErrVoterStateLost", err)
	}

	// Surviving 2-node quorum remains intact and serves linearizable reads.
	rows, err := fx.hosts[1].Query(ctx, rhiza.QueryRequest{
		SQL:         "SELECT v FROM voter_seed",
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil || len(rows.Rows) != 1 || rows.Rows[0][0] != "intact" {
		t.Fatalf("surviving quorum read failed: %+v err=%v", rows, err)
	}
}

// T1-R3-02
func TestManagedHAR3SamePodRestartWithPersistedWAL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	cluster := newManagedContainerCluster(t, false)
	cluster.waitAllReady(ctx)

	beforeAdmit, err := operator.LoadV1Alpha2Admission(ctx, cluster.store, cluster.ref)
	if err != nil {
		t.Fatal(err)
	}

	// Restart main container process in Pod 0 keeping the exact same POD_UID and /var/lib/rhiza WAL.
	p0 := cluster.pods[0]
	stopGoauthyInContainer(t, p0)
	cluster.startGoauthyInContainer(p0, false)
	cluster.waitAllReady(ctx)

	afterAdmit, err := operator.LoadV1Alpha2Admission(ctx, cluster.store, cluster.ref)
	if err != nil {
		t.Fatal(err)
	}
	if _, hasRepair := afterAdmit.Repair(); hasRepair {
		_, hadBefore := beforeAdmit.Repair()
		if !hadBefore {
			t.Fatal("same-Pod restart with persisted WAL unexpectedly triggered voter replacement")
		}
	}
}

// T1-R3-03
func TestManagedHAR3ReplacementPodAddThenRemoveLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, true)
	fx.readyAll(t, ctx)

	if _, err := fx.hosts[1].Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "r3-add-remove-schema",
		SQL:       "CREATE TABLE repl (v TEXT) STRICT",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.hosts[1].Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "r3-add-remove-seed",
		SQL:       "INSERT INTO repl VALUES ('alive')",
	}); err != nil {
		t.Fatal(err)
	}

	oldNodeID := fx.configs[0].Runtime.NodeID
	if err := fx.hosts[0].Close(); err != nil {
		t.Fatal(err)
	}
	fx.hosts[0] = nil

	newPodUID := "pod-uid-0b-" + randomHex(t, 4)
	cand := fx.prepareReplacementPod(t, "goauthy-0b", newPodUID, false)
	newHost, _ := fx.completeReplacementPod(t, ctx, fx.hosts[1], "goauthy-0", cand)

	rec, ok, err := fx.kube.repairRecord(ctx, fx.store)
	if err != nil || !ok || rec.State != "Completed" {
		t.Fatalf("repair record ok=%t state=%v err=%v", ok, rec, err)
	}
	if rec.Plan.Sequence != operator.V1Alpha2RepairAddThenRemove {
		t.Fatalf("repair sequence=%q, want addThenRemove", rec.Plan.Sequence)
	}
	if rec.AddCompletion == nil || rec.AddCompletion.Kind != "Terminal" || rec.Completion == nil || rec.Completion.Kind != "Terminal" {
		t.Fatalf("incomplete terminal proofs: add=%+v completion=%+v", rec.AddCompletion, rec.Completion)
	}
	if slices.Contains(rec.Completion.FinalVoterIDs, oldNodeID) || !slices.Contains(rec.Completion.FinalVoterIDs, cand.NodeID) {
		t.Fatalf("FinalVoterIDs=%v must include %s and exclude %s", rec.Completion.FinalVoterIDs, cand.NodeID, oldNodeID)
	}

	rows, err := newHost.Query(ctx, rhiza.QueryRequest{SQL: "SELECT v FROM repl", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(rows.Rows) != 1 || rows.Rows[0][0] != "alive" {
		t.Fatalf("replacement host readback=%+v err=%v", rows, err)
	}
}

// T1-R3-04
func TestManagedHAR3LearnerBootstrapAwaitsClosedRepairHandoff(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, true)
	fx.readyAll(t, ctx)

	if err := fx.hosts[0].Close(); err != nil {
		t.Fatal(err)
	}
	fx.hosts[0] = nil
	fx.kube.DeletePod("goauthy-0")

	cand := fx.prepareReplacementPod(t, "goauthy-0b", "pod-uid-0b-"+randomHex(t, 4), false)

	// Before Closed repair + PreparedHandoff exist, CheckGate must return ErrLearnerAdmissionPending.
	if _, err := managedbootstrap.CheckGate(ctx, fx.store.Kube, fx.ref, 0, cand.PodName, cand.PodUID, cand.IdentityPath); !errors.Is(err, managedbootstrap.ErrLearnerAdmissionPending) {
		t.Fatalf("CheckGate before repair err=%v, want ErrLearnerAdmissionPending", err)
	}

	// Start AwaitBootstrapWithRepair in background; verify it blocks until ReplaceVoter captures PreparedHandoff.
	awaitDone := make(chan error, 1)
	go func() {
		awaitDone <- managedbootstrap.AwaitBootstrapWithRepair(ctx, fx.store.Kube, fx.ref, 0, cand.PodName, cand.PodUID, cand.IdentityPath, cand.BootstrapOut, cand.RepairOut)
	}()

	select {
	case err := <-awaitDone:
		t.Fatalf("AwaitBootstrapWithRepair exited early before Closed repair handoff: %v", err)
	case <-time.After(300 * time.Millisecond):
	}

	_, portStr, _ := net.SplitHostPort(cand.PeerAddr)
	peerPort, _ := strconv.Atoi(portStr)
	obs, err := operator.ObserveV1Alpha2ManagedPods(ctx, fx.store, fx.ref, peerPort)
	if err != nil {
		t.Fatal(err)
	}
	var present []quepaxa.NodeID
	var req operator.V1Alpha2RepairPodRequest
	for _, o := range obs {
		present = append(present, o.Member.NodeID)
		if o.Member.PodUID == cand.PodUID {
			req = o.Member
			req.PeerURL = "quic://" + cand.PeerAddr
		}
	}
	plan, err := fx.hosts[1].PlanVoterReplacement(ctx, req, present)
	if err != nil || plan == nil {
		t.Fatalf("PlanVoterReplacement: %v", err)
	}

	replaceErr := make(chan error, 1)
	go func() {
		replaceErr <- fx.hosts[1].ReplaceVoter(ctx, *plan)
	}()

	if err := <-awaitDone; err != nil {
		t.Fatalf("AwaitBootstrapWithRepair failed: %v", err)
	}
	if _, err := os.Stat(cand.BootstrapOut); err != nil {
		t.Fatalf("missing bootstrap.json: %v", err)
	}
	if _, err := os.Stat(cand.RepairOut); err != nil {
		t.Fatalf("missing repair.json: %v", err)
	}

	cfg := fx.loadReplacementConfigInTempDir(t, ctx, cand)
	h, err := managedsql.Open(ctx, cfg)
	if h != nil {
		t.Cleanup(func() { _ = h.Close() })
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := <-replaceErr; err != nil {
		t.Fatalf("ReplaceVoter: %v", err)
	}
}

// T1-R3-05
func TestManagedHAR3LeaveVoterScaleDownFromFourToThree(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, true)
	fx.readyAll(t, ctx)

	// Scale 3 -> 4 voters first.
	fx.kube.SetVoterCount(4)
	pod4 := fx.prepareReplacementPod(t, "goauthy-3", "pod-uid-3-"+randomHex(t, 4), false)
	_, portStr, _ := net.SplitHostPort(pod4.PeerAddr)
	peerPort, _ := strconv.Atoi(portStr)
	obs, err := operator.ObserveV1Alpha2ManagedPods(ctx, fx.store, fx.ref, peerPort)
	if err != nil {
		t.Fatal(err)
	}
	var present []quepaxa.NodeID
	var req operator.V1Alpha2RepairPodRequest
	for _, o := range obs {
		present = append(present, o.Member.NodeID)
		if o.Member.PodUID == pod4.PodUID {
			req = o.Member
			req.PeerURL = "quic://" + pod4.PeerAddr
		}
	}
	enrollPlan, err := fx.hosts[0].PlanVoterReplacement(ctx, req, present)
	if err != nil || enrollPlan == nil || enrollPlan.Sequence != operator.V1Alpha2RepairAdd {
		t.Fatalf("PlanVoterReplacement(4th) plan=%+v err=%v", enrollPlan, err)
	}
	enrollDone := make(chan error, 1)
	go func() {
		enrollDone <- fx.hosts[0].ReplaceVoter(ctx, *enrollPlan)
	}()
	if err := managedbootstrap.AwaitBootstrapWithRepair(ctx, fx.store.Kube, fx.ref, 0, pod4.PodName, pod4.PodUID, pod4.IdentityPath, pod4.BootstrapOut, pod4.RepairOut); err != nil {
		t.Fatalf("AwaitBootstrapWithRepair(4th): %v", err)
	}
	cfg4 := fx.loadReplacementConfigInTempDir(t, ctx, pod4)
	h4, err := managedsql.Open(ctx, cfg4)
	if h4 != nil {
		t.Cleanup(func() { _ = h4.Close() })
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := <-enrollDone; err != nil {
		t.Fatalf("ReplaceVoter(enroll 4th): %v", err)
	}
	waitHostReady(t, ctx, h4, "host-4")

	// Scale 4 -> 3 via LeaveVoter.
	fx.kube.SetVoterCount(3)
	if err := fx.hosts[0].LeaveVoter(ctx, managedsql.LeaveVoterRequest{NodeID: pod4.NodeID}); err != nil {
		t.Fatalf("LeaveVoter(4th): %v", err)
	}
	rec, ok, err := fx.kube.repairRecord(ctx, fx.store)
	if err != nil || !ok || rec.State != "Completed" || rec.Plan.Sequence != operator.V1Alpha2RepairLeave {
		t.Fatalf("leave repair record ok=%t rec=%+v err=%v", ok, rec, err)
	}
	if len(rec.Completion.FinalVoterIDs) != 3 || slices.Contains(rec.Completion.FinalVoterIDs, pod4.NodeID) {
		t.Fatalf("unexpected FinalVoterIDs after LeaveVoter: %v", rec.Completion.FinalVoterIDs)
	}
}

// T1-R3-06
func TestManagedHAR3AutomaticReplacementLoopRecoversLostPod(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	cluster := newManagedContainerCluster(t, false)
	cluster.waitAllReady(ctx)

	oldNodeID := cluster.pods[0].NodeID
	newUID := "pod-uid-auto-" + randomHex(t, 4)
	newNodeID := managedNodeID(t, newUID)

	cluster.replacePod(0, "goauthy-0-repl", newUID, "dev-1", false)
	cluster.waitAllReady(ctx)

	// Verify JWKS matches across all 3 containers and repair completed cleanly.
	client := &http.Client{Timeout: 10 * time.Second}
	baseJWKS, _ := fetchJWKS(t, client, cluster.baseURL(0))
	for i := 1; i < 3; i++ {
		otherJWKS, _ := fetchJWKS(t, client, cluster.baseURL(i))
		if string(otherJWKS) != string(baseJWKS) {
			t.Fatalf("pod %d JWKS mismatch after replacement:\n%s\nvs\n%s", i, otherJWKS, baseJWKS)
		}
	}

	rec, ok, err := cluster.kube.repairRecord(ctx, cluster.store)
	if err != nil || !ok || rec.State != "Completed" {
		t.Fatalf("repair status ok=%t rec=%+v err=%v", ok, rec, err)
	}
	if !slices.Contains(rec.Completion.FinalVoterIDs, newNodeID) || slices.Contains(rec.Completion.FinalVoterIDs, oldNodeID) {
		t.Fatalf("FinalVoterIDs=%v want +%s -%s", rec.Completion.FinalVoterIDs, newNodeID, oldNodeID)
	}
	if strings.Contains(cluster.logs(0), "voter_state") {
		t.Fatalf("replacement Pod 0 logged voter_state failure:\n%s", cluster.logs(0))
	}
}

// T2-R3-01
func TestManagedHAR3BoundaryLeaveVoterRejectedAtThreeNodes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, true)
	fx.readyAll(t, ctx)

	err := fx.hosts[0].LeaveVoter(ctx, managedsql.LeaveVoterRequest{NodeID: fx.configs[1].Runtime.NodeID})
	if err == nil || !strings.Contains(err.Error(), "one-voter desired-count reduction") {
		t.Fatalf("LeaveVoter at 3 nodes err=%v, want rejection", err)
	}
}

// T2-R3-02
func TestManagedHAR3BoundaryLeaveVoterSelfLeaveRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 4, true)
	fx.readyAll(t, ctx)
	fx.kube.SetVoterCount(3)

	err := fx.hosts[0].LeaveVoter(ctx, managedsql.LeaveVoterRequest{NodeID: fx.configs[0].Runtime.NodeID})
	if !errors.Is(err, network.ErrInvalidRequest) {
		t.Fatalf("self LeaveVoter err=%v, want network.ErrInvalidRequest", err)
	}
}

// T2-R3-03
func TestManagedHAR3BoundaryPlanReplacementRejectsMultipleMissingOrSelf(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, true)
	fx.readyAll(t, ctx)

	cand := fx.prepareReplacementPod(t, "goauthy-cand", "pod-uid-cand-"+randomHex(t, 4), false)
	req := operator.V1Alpha2RepairPodRequest{
		PodName:   cand.PodName,
		PodUID:    cand.PodUID,
		NodeID:    cand.NodeID,
		PublicKey: cand.PublicKey,
		PeerURL:   "quic://" + cand.PeerAddr,
	}

	// Only 1 voter reported present (2 missing) -> rejected.
	if _, err := fx.hosts[0].PlanVoterReplacement(ctx, req, []quepaxa.NodeID{fx.configs[0].Runtime.NodeID}); err == nil {
		t.Fatal("PlanVoterReplacement accepted 2 missing voters")
	}
	// Duplicate present IDs -> rejected.
	if _, err := fx.hosts[0].PlanVoterReplacement(ctx, req, []quepaxa.NodeID{fx.configs[0].Runtime.NodeID, fx.configs[0].Runtime.NodeID}); err == nil {
		t.Fatal("PlanVoterReplacement accepted duplicate present IDs")
	}
	// Local node ID reported missing -> rejected.
	if _, err := fx.hosts[0].PlanVoterReplacement(ctx, req, []quepaxa.NodeID{fx.configs[1].Runtime.NodeID, fx.configs[2].Runtime.NodeID}); err == nil {
		t.Fatal("PlanVoterReplacement accepted missing self")
	}
}

// T2-R3-04
func TestManagedHAR3BoundaryRetiredVoterIDCannotReEnroll(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, true)
	fx.readyAll(t, ctx)

	retiredID := fx.configs[0].Runtime.NodeID
	if err := fx.hosts[0].Close(); err != nil {
		t.Fatal(err)
	}
	fx.hosts[0] = nil

	cand := fx.prepareReplacementPod(t, "goauthy-0b", "pod-uid-0b-"+randomHex(t, 4), false)
	_, _ = fx.completeReplacementPod(t, ctx, fx.hosts[1], "goauthy-0", cand)

	// Attempting to re-enroll the retired NodeID must fail closed.
	_, err := fx.hosts[1].PlanVoterReplacement(ctx, operator.V1Alpha2RepairPodRequest{
		PodName:   "goauthy-retired",
		PodUID:    fx.configs[0].PodUID,
		NodeID:    retiredID,
		PublicKey: cand.PublicKey,
		PeerURL:   "quic://127.0.0.1:8444",
	}, []quepaxa.NodeID{fx.configs[1].Runtime.NodeID, fx.configs[2].Runtime.NodeID, cand.NodeID})
	if err == nil || !strings.Contains(err.Error(), "retired voter identity") {
		t.Fatalf("re-enroll retired voter err=%v, want retired voter rejection", err)
	}
}

// T2-R3-05
func TestManagedHAR3BoundaryIdentitySubstitutionPodNameVsPodUIDRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, true)
	cfg := fx.configs[0]
	cfg.Runtime.NodeID = "goauthy-0" // Pod name instead of types.ManagedNodeID(PodUID)
	cfg.Runtime.DataDir = t.TempDir()

	h, err := managedsql.Open(ctx, cfg)
	if h != nil {
		_ = h.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "runtime member identity differs") {
		t.Fatalf("PodName substitution err=%v, want identity mismatch rejection", err)
	}
}

// T2-R3-06
func TestManagedHAR3BoundaryQuorumLossFailsClosedWithoutMutatingMembership(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, true)
	fx.readyAll(t, ctx)

	if _, err := fx.hosts[0].Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "r3-quorum-schema",
		SQL:       "CREATE TABLE qtest (v INTEGER) STRICT",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.hosts[0].Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "r3-quorum-seed",
		SQL:       "INSERT INTO qtest VALUES (7)",
	}); err != nil {
		t.Fatal(err)
	}

	// Stop 2 of 3 voters -> quorum lost.
	for _, i := range []int{1, 2} {
		if err := fx.hosts[i].Close(); err != nil {
			t.Fatal(err)
		}
		fx.hosts[i] = nil
	}

	writeCtx, cancelWrite := context.WithTimeout(ctx, 2*time.Second)
	defer cancelWrite()
	if _, err := fx.hosts[0].Execute(writeCtx, rhiza.ExecuteRequest{
		RequestID: "r3-no-quorum",
		SQL:       "INSERT INTO qtest VALUES (99)",
	}); err == nil {
		t.Fatal("Execute succeeded without quorum")
	}

	// Plan/ReplaceVoter must fail without mutating membership.
	cand := fx.prepareReplacementPod(t, "goauthy-nq", "pod-uid-nq-"+randomHex(t, 4), false)
	planCtx, cancelPlan := context.WithTimeout(ctx, 2*time.Second)
	defer cancelPlan()
	if _, err := fx.hosts[0].PlanVoterReplacement(planCtx, operator.V1Alpha2RepairPodRequest{
		PodName:   cand.PodName,
		PodUID:    cand.PodUID,
		NodeID:    cand.NodeID,
		PublicKey: cand.PublicKey,
		PeerURL:   "quic://" + cand.PeerAddr,
	}, []quepaxa.NodeID{fx.configs[0].Runtime.NodeID}); err == nil {
		t.Fatal("PlanVoterReplacement succeeded with 2 missing voters / no quorum")
	}

	// Reopen persisted node 1 -> quorum restored.
	h1, err := managedsql.Open(ctx, fx.configs[1])
	if err != nil {
		t.Fatalf("reopen node 1: %v", err)
	}
	fx.hosts[1] = h1
	waitHostReady(t, ctx, h1, "reopened-host-1")

	var rows rhiza.QueryResponse
	readDeadline := time.Now().Add(40 * time.Second)
	for {
		rows, err = fx.hosts[0].Query(ctx, rhiza.QueryRequest{SQL: "SELECT v FROM qtest", Consistency: rhiza.ConsistencyLinearizable})
		if err == nil {
			break
		}
		if (!errors.Is(err, rhiza.ErrNotReady) && !strings.Contains(err.Error(), "internal application has unresolved certified history")) || !time.Now().Before(readDeadline) {
			break
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			t.Fatalf("post-quorum-restore read canceled: %v (last=%v)", ctx.Err(), err)
		case <-timer.C:
		}
	}
	if err != nil || len(rows.Rows) != 1 || rows.Rows[0][0] != int64(7) {
		t.Fatalf("post-quorum-restore read=%+v err=%v", rows, err)
	}
}
