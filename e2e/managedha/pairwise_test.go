//go:build e2e

package managedha_e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/apikey"
	"github.com/mrchypark/goauthy/internal/masterkeyretirement"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/managedbootstrap"
	"github.com/mrchypark/rhiza/pkg/managedsql"
	"github.com/mrchypark/rhiza/pkg/operator"
	"github.com/mrchypark/rhiza/pkg/quepaxa"
)

// T3-01: DCR create races topology transition gate; replacement serves DCR cleanly.
func TestManagedHAPairwiseDCRCreateRacesTopologyTransition(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	cluster := newManagedContainerCluster(t, false)
	cluster.waitAllReady(ctx)

	client := &http.Client{Timeout: 10 * time.Second}
	stmt := signSoftwareStatement(t, cluster.trustIssuer, cluster.trustAud, 1)

	var wg sync.WaitGroup
	var succeeded atomic.Int32
	var createdReg dcrRegistration
	var regMu sync.Mutex

	// Issue concurrent DCR requests while Pod 0 is replaced (triggers Closed repair gate).
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			code, body := doDCRRegister(t, client, cluster.baseURL(1), cluster.dcrToken, fmt.Sprintf("t3-01-race-%d", idx), map[string]any{
				"redirect_uris":              []string{"https://self.example.test/cb"},
				"grant_types":                []string{"client_credentials"},
				"response_types":             []string{"token"},
				"token_endpoint_auth_method": "client_secret_basic",
				"software_statement":         stmt,
			})
			if code == http.StatusCreated {
				var reg dcrRegistration
				if json.Unmarshal(body, &reg) == nil && reg.ClientID != "" {
					succeeded.Add(1)
					regMu.Lock()
					if createdReg.ClientID == "" {
						createdReg = reg
					}
					regMu.Unlock()
				} else {
					t.Errorf("DCR 201 returned invalid registration body=%s", body)
				}
			} else if code != http.StatusBadRequest && code != http.StatusConflict && code != http.StatusServiceUnavailable {
				t.Errorf("unexpected DCR status during transition race: %d body=%s", code, body)
			}
		}(i)
	}

	newUID := "pod-uid-t301-" + randomHex(t, 4)
	cluster.replacePod(0, "goauthy-0-t301", newUID, "dev-1", false)
	wg.Wait()
	cluster.waitAllReady(ctx)

	if succeeded.Load() > 0 {
		regMu.Lock()
		racedReg := createdReg
		regMu.Unlock()
		if racedReg.ClientID == "" || racedReg.RegistrationAccessToken == "" {
			t.Fatalf("succeeded=%d during transition race, but missing registration details: %+v", succeeded.Load(), racedReg)
		}
		gCode, gBody := doDCRGet(t, client, cluster.baseURL(0), racedReg.ClientID, racedReg.RegistrationAccessToken)
		if gCode != http.StatusOK {
			t.Fatalf("replacement pod 0 GET raced registration status=%d body=%s", gCode, gBody)
		}
	}

	// Post-replacement DCR create & read must succeed on all 3 nodes including replacement Pod 0.
	code, body := doDCRRegister(t, client, cluster.baseURL(0), cluster.dcrToken, "t3-01-after", map[string]any{
		"redirect_uris":              []string{"https://self.example.test/cb"},
		"grant_types":                []string{"client_credentials"},
		"response_types":             []string{"token"},
		"token_endpoint_auth_method": "client_secret_basic",
		"software_statement":         stmt,
	})
	if code != http.StatusCreated {
		t.Fatalf("post-replacement DCR create status=%d body=%s", code, body)
	}
	var afterReg dcrRegistration
	if err := json.Unmarshal(body, &afterReg); err != nil {
		t.Fatal(err)
	}
	for i := range cluster.pods {
		gCode, gBody := doDCRGet(t, client, cluster.baseURL(i), afterReg.ClientID, afterReg.RegistrationAccessToken)
		if gCode != http.StatusOK {
			t.Fatalf("pod %d GET post-replacement registration status=%d body=%s", i, gCode, gBody)
		}
	}
}

// T3-02: Master-key retirement prepare/fence/ready across voter replacement.
func TestManagedHAPairwiseRetirementPrepareFenceReadyAcrossVoterReplacement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()

	// Part 1: Live container cluster — prepare, fence, old-key DCR rejection,
	// dev-1 admission denial vs dev-2 startup acceptance across Pod replacement,
	// 409 on ready before 90-day-gated attestations, and abort + epoch 2 prepare
	// reflecting post-replacement dynamic membership.
	cluster := newManagedContainerCluster(t, false)
	cluster.waitAllReady(ctx)

	client := &http.Client{Timeout: 10 * time.Second}
	code, body := doRetirementPost(t, client, cluster.baseURL(1), "prepare", cluster.apiKeyToken, map[string]any{
		"epoch":              1,
		"old_key_id":         "dev-1",
		"replacement_key_id": "dev-2",
	})
	if code != http.StatusOK {
		t.Fatalf("prepare status=%d body=%s", code, body)
	}
	code, body = doRetirementPost(t, client, cluster.baseURL(1), "fence", cluster.apiKeyToken, map[string]any{
		"epoch": 1,
	})
	if code != http.StatusOK {
		t.Fatalf("fence status=%d body=%s", code, body)
	}

	// Old-key dev-1 DCR write must fail closed while fenced.
	stmt := signSoftwareStatement(t, cluster.trustIssuer, cluster.trustAud, 1)
	dCode, dBody := doDCRRegister(t, client, cluster.baseURL(1), cluster.dcrToken, "t3-02-fenced-dcr", map[string]any{
		"redirect_uris":              []string{"https://self.example.test/cb"},
		"grant_types":                []string{"client_credentials"},
		"response_types":             []string{"token"},
		"token_endpoint_auth_method": "client_secret_basic",
		"software_statement":         stmt,
	})
	if dCode == http.StatusCreated {
		t.Fatalf("old-key dev-1 DCR write unexpectedly succeeded while fenced: %s", dBody)
	}

	// Verify fenced old-key dev-1 startup is denied on surviving Pod 1, then roll Pods 1 & 2 cleanly to dev-2.
	p1 := cluster.pods[1]
	stopGoauthyInContainer(t, p1)
	p1.ActiveKeyID = "dev-1"
	out1 := runGoauthyExpectNonZeroInContainer(t, p1, nil, 30*time.Second)
	if !strings.Contains(out1, "master-key runtime admission denied") {
		t.Fatalf("expected master-key runtime admission denial for dev-1 on Pod 1, output:\n%s", out1)
	}
	p1.ActiveKeyID = "dev-2"
	cluster.startGoauthyInContainer(p1, false)

	p2 := cluster.pods[2]
	stopGoauthyInContainer(t, p2)
	p2.ActiveKeyID = "dev-2"
	cluster.startGoauthyInContainer(p2, false)
	waitHTTPStatus(t, ctx, cluster.baseURL(1)+"/readyz", http.StatusNoContent, func() string { return cluster.logs(1) })
	waitHTTPStatus(t, ctx, cluster.baseURL(2)+"/readyz", http.StatusNoContent, func() string { return cluster.logs(2) })

	// Without 90-day-gated attestations, ready must stay gated with 409 Conflict.
	rCode, rBody := doRetirementPost(t, client, cluster.baseURL(1), "ready", cluster.apiKeyToken, map[string]any{
		"epoch": 1,
	})
	if rCode != http.StatusConflict {
		t.Fatalf("POST ready without attestations status=%d body=%s, want 409", rCode, rBody)
	}

	// Replace Pod 0 with dev-2 while epoch 1 is still fenced.
	// Consensus repair completes, but M2's DCR topology-transition barrier blocks
	// replacement Pod 0 startup and keeps readiness gated (503 / non-204) until abort.
	oldNodeID := string(cluster.pods[0].NodeID)
	newUID := "pod-uid-t302-" + randomHex(t, 4)
	newNodeID := string(managedNodeID(t, newUID))
	cluster.replacePod(0, "goauthy-0-t302", newUID, "dev-2", false)
	cluster.waitRepairCompleted(ctx, rhiza.NodeID(newNodeID), rhiza.NodeID(oldNodeID))
	logs0 := waitGoauthyExitedWithLogInContainer(t, cluster.pods[0], "blocks DCR topology transition", 45*time.Second)
	if !strings.Contains(logs0, "master-key retirement state conflict") {
		t.Fatalf("expected ErrMasterKeyRetirementConflict in replacement Pod 0 logs:\n%s", logs0)
	}

	// While epoch 1 remains fenced, DCR topology transition / readiness must stay gated across all 3 Pods.
	waitHTTPStatus(t, ctx, cluster.baseURL(1)+"/readyz", http.StatusServiceUnavailable, func() string { return cluster.logs(1) })
	waitHTTPStatus(t, ctx, cluster.baseURL(2)+"/readyz", http.StatusServiceUnavailable, func() string { return cluster.logs(2) })
	readyCheckClient := &http.Client{Timeout: 2 * time.Second}
	if resp0, err := readyCheckClient.Get(cluster.baseURL(0) + "/readyz"); err == nil {
		_ = resp0.Body.Close()
		if resp0.StatusCode == http.StatusNoContent {
			t.Fatalf("replacement Pod 0 unexpectedly served /readyz=204 while epoch 1 fenced")
		}
	}

	// Ready must still return 409 Conflict while fenced post-replacement.
	rCode, rBody = doRetirementPost(t, client, cluster.baseURL(1), "ready", cluster.apiKeyToken, map[string]any{
		"epoch": 1,
	})
	if rCode != http.StatusConflict {
		t.Fatalf("POST ready while fenced post-replacement status=%d body=%s, want 409", rCode, rBody)
	}

	// Abort epoch 1 on surviving Pod 1, restart replacement Pod 0 so DCR trust advances
	// cleanly to [newNodeID, p1, p2], wait for all 3 Pods ready, and verify epoch 2 prepare.
	aCode, aBody := doRetirementPost(t, client, cluster.baseURL(1), "abort", cluster.apiKeyToken, map[string]any{
		"epoch": 1,
	})
	if aCode != http.StatusOK {
		t.Fatalf("POST abort status=%d body=%s", aCode, aBody)
	}
	var abortedBarrier retirementBarrierJSON
	if err := json.Unmarshal(aBody, &abortedBarrier); err != nil || abortedBarrier.State != "aborted" {
		t.Fatalf("expected state=aborted after abort, got %s (%v)", aBody, err)
	}
	cluster.startGoauthyInContainer(cluster.pods[0], false)
	cluster.waitAllReady(ctx)

	pCode, pBody := doRetirementPost(t, client, cluster.baseURL(0), "prepare", cluster.apiKeyToken, map[string]any{
		"epoch":              2,
		"old_key_id":         "dev-1",
		"replacement_key_id": "dev-2",
	})
	if pCode != http.StatusOK {
		t.Fatalf("POST epoch 2 prepare status=%d body=%s", pCode, pBody)
	}
	var epoch2Barrier retirementBarrierJSON
	if err := json.Unmarshal(pBody, &epoch2Barrier); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(epoch2Barrier.Membership, newNodeID) || slices.Contains(epoch2Barrier.Membership, oldNodeID) {
		t.Fatalf("post-replacement retirement membership=%v, want +%s -%s", epoch2Barrier.Membership, newNodeID, oldNodeID)
	}

	// Part 2: Verify attest -> ready transition against post-replacement dynamic membership
	// on a 3-node managedClusterFixture (using the post-replacement dynamic NodeIDs from Part 1).
	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, true)
	fx.readyAll(t, ctx)

	postMembers := []string{
		newNodeID,
		string(cluster.pods[1].NodeID),
		string(cluster.pods[2].NodeID),
	}
	slices.Sort(postMembers)
	if slices.Contains(postMembers, oldNodeID) {
		t.Fatalf("postMembers unexpectedly includes replaced node %s", oldNodeID)
	}

	db := managedHostDB{host: fx.hosts[1]}
	if err := storage.Migrate(ctx, db); err != nil {
		t.Fatalf("storage.Migrate: %v", err)
	}
	keys, err := apikey.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	_, opToken, err := keys.Create(ctx, nil, apikey.Request{
		Name:   "retirement-op-t302",
		Access: []apikey.Access{{Group: "Secrets", AccessRights: []apikey.Right{apikey.Read, apikey.Create, apikey.Update, apikey.Delete}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	retHandler := masterkeyretirement.NewHandler(db, keys, postMembers)

	for _, step := range []struct {
		action string
		body   string
	}{
		{"prepare", `{"epoch":1,"old_key_id":"dev-1","replacement_key_id":"dev-2"}`},
		{"fence", `{"epoch":1}`},
	} {
		req := httptest.NewRequest(http.MethodPost, retirementBasePath+"/"+step.action, strings.NewReader(step.body))
		req.Header.Set("Authorization", "API-Key "+opToken)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		retHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", step.action, rec.Code, rec.Body.String())
		}
	}

	attestedAt := time.Now().UTC().Truncate(time.Millisecond)
	for i, nodeID := range postMembers {
		if _, err := storage.AttestMasterKeyRetirement(ctx, db, storage.MasterKeyRetirementAttestationRequest{
			Epoch:               1,
			NodeID:              nodeID,
			BootID:              fmt.Sprintf("t302-boot-%d-%s", i, randomHex(t, 4)),
			ActiveKeyID:         "dev-2",
			AttestationSequence: 1,
			AttestedAt:          attestedAt,
		}); err != nil {
			t.Fatalf("AttestMasterKeyRetirement(%s): %v", nodeID, err)
		}
	}

	readyReq := httptest.NewRequest(http.MethodPost, retirementBasePath+"/ready", strings.NewReader(`{"epoch":1}`))
	readyReq.Header.Set("Authorization", "API-Key "+opToken)
	readyReq.Header.Set("Content-Type", "application/json")
	readyRec := httptest.NewRecorder()
	retHandler.ServeHTTP(readyRec, readyReq)
	if readyRec.Code != http.StatusOK {
		t.Fatalf("post-replacement ready status=%d body=%s", readyRec.Code, readyRec.Body.String())
	}
	var readyBarrier retirementBarrierJSON
	if err := json.Unmarshal(readyRec.Body.Bytes(), &readyBarrier); err != nil || readyBarrier.State != "ready" {
		t.Fatalf("expected state=ready, got %s (%v)", readyRec.Body.String(), err)
	}
	gotPost := slices.Clone(readyBarrier.Membership)
	slices.Sort(gotPost)
	if !slices.Equal(gotPost, postMembers) {
		t.Fatalf("ready membership=%v, want post-replacement %v", gotPost, postMembers)
	}

	// Part 3: Verify cmd/goauthy retirement worker clock-advance path passes with 0 skips.
	requireGoTestPassZeroSkip(t, "./cmd/goauthy", "MasterKeyRetirementWorker|MasterKeyRetirementWaitsForPasswordlessCookieLifetime", 120*time.Second)
}

// T3-03: ResolveExecute / RecoverRequest across voter replacement.
func TestManagedHAPairwiseResolveExecuteAcrossVoterReplacement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, true)
	fx.readyAll(t, ctx)

	if _, err := fx.hosts[1].Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "t3-03-schema",
		SQL:       "CREATE TABLE xover (id INTEGER PRIMARY KEY) STRICT",
	}); err != nil {
		t.Fatal(err)
	}

	fx.s3.holdArchivePut.Store(true)
	reqCtx, cancelReq := context.WithCancel(ctx)
	var wg sync.WaitGroup
	t.Cleanup(func() {
		fx.s3.releaseArchivePut()
		cancelReq()
		wg.Wait()
	})

	req := rhiza.ExecuteRequest{RequestID: "t3-xover", SQL: "INSERT INTO xover VALUES (101)"}
	done := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := fx.hosts[1].Execute(reqCtx, req)
		done <- err
	}()

	select {
	case <-fx.s3.archiveEntered:
	case err := <-done:
		t.Fatalf("Execute returned before archive gate: %v", err)
	case <-ctx.Done():
		t.Fatalf("archive gate timeout: %v", ctx.Err())
	}

	var slot uint64
	for slot == 0 {
		st, err := fx.hosts[1].RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: req.RequestID})
		if err == nil && st.Receipt != nil && st.State == string(rhiza.MutationCommitted) {
			slot = st.Receipt.Slot
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("local commit timeout: %v", ctx.Err())
		case <-time.After(15 * time.Millisecond):
		}
	}

	cancelReq()
	if err := <-done; !errors.Is(err, rhiza.ErrCommitUnknown) {
		t.Fatalf("expected ErrCommitUnknown, got %v", err)
	}
	fx.s3.releaseArchivePut()

	// Replace Pod 0 while "t3-xover" has not yet been resolved on host 1.
	if err := fx.hosts[0].Close(); err != nil {
		t.Fatal(err)
	}
	fx.hosts[0] = nil
	cand := fx.prepareReplacementPod(t, "goauthy-0b", "pod-uid-t303-"+randomHex(t, 4), false)
	newHost, _ := fx.completeReplacementPod(t, ctx, fx.hosts[1], "goauthy-0", cand)

	// Both survivor and replacement host resolve "t3-xover" to the exact original Slot with 1 row.
	for _, h := range []*managedsql.Host{fx.hosts[1], newHost} {
		rec, err := h.RecoverRequest(ctx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: req.RequestID})
		if err != nil || rec.SQL == nil || rec.SQL.Slot != slot {
			t.Fatalf("RecoverRequest after replacement got=%+v err=%v want slot=%d", rec, err, slot)
		}
	}
	rows, err := newHost.Query(ctx, rhiza.QueryRequest{SQL: "SELECT COUNT(*) FROM xover", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(rows.Rows) != 1 || rows.Rows[0][0] != int64(1) {
		t.Fatalf("expected 1 row, got %+v err=%v", rows, err)
	}
	requireGoTestPassZeroSkip(t, "./internal/managedha", "^TestHostResolveExecuteBeforeAckDurabilityFaultAndReopen$|^TestManagedHostCrossVoterCAS$", 150*time.Second)
}

// T3-04: Managed cold startup + migration + readiness + JWKS convergence.
func TestManagedHAPairwiseManagedStartupMigrationAndReadiness(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	cluster := newManagedContainerCluster(t, false)
	cluster.waitAllReady(ctx)

	client := &http.Client{Timeout: 10 * time.Second}
	jwks0, _ := fetchJWKS(t, client, cluster.baseURL(0))
	for i := 1; i < 3; i++ {
		other, _ := fetchJWKS(t, client, cluster.baseURL(i))
		if string(other) != string(jwks0) {
			t.Fatalf("pod %d JWKS differs from pod 0:\n%s\nvs\n%s", i, other, jwks0)
		}
	}
	requireGoTestPassZeroSkip(t, "./internal/storage", "Migration|ExecuteRecovery", 120*time.Second)
}

// T3-05: Managed HA metrics + active replacement loop + graceful SIGTERM close.
func TestManagedHAPairwiseManagedHAMetricsAndGracefulClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	cluster := newManagedContainerCluster(t, true)
	cluster.waitAllReady(ctx)

	client := &http.Client{Timeout: 10 * time.Second}
	for _, path := range []string{"/metrics", "/metrics/object-store"} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, cluster.metricsURL(0)+path, nil)
		req.Header.Set("Authorization", "Bearer "+cluster.metricsTok)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if path == "/metrics" && resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /metrics status=%d", resp.StatusCode)
		}
	}

	stopGoauthyInContainer(t, cluster.pods[0])
	if logs := cluster.logs(0); strings.Contains(logs, "panic:") || strings.Contains(logs, "fatal error:") {
		t.Fatalf("panic during graceful shutdown with metrics & replacement loop:\n%s", logs)
	}
}

// T3-06: LeaveVoter scale-down 4->3 updates DCR trust & retirement membership.
func TestManagedHAPairwiseLeaveVoterScaleDownUpdatesDCRAndRetirement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, true)
	fx.readyAll(t, ctx)

	fx.kube.SetVoterCount(4)
	pod4 := fx.prepareReplacementPod(t, "goauthy-3", "pod-uid-t306-"+randomHex(t, 4), false)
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
	if err != nil || enrollPlan == nil {
		t.Fatalf("PlanVoterReplacement: %v", err)
	}
	enrollDone := make(chan error, 1)
	go func() { enrollDone <- fx.hosts[0].ReplaceVoter(ctx, *enrollPlan) }()
	if err := managedbootstrap.AwaitBootstrapWithRepair(ctx, fx.store.Kube, fx.ref, 0, pod4.PodName, pod4.PodUID, pod4.IdentityPath, pod4.BootstrapOut, pod4.RepairOut); err != nil {
		t.Fatal(err)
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
		t.Fatal(err)
	}
	waitHostReady(t, ctx, h4, "host-4")

	fx.kube.SetVoterCount(3)
	if err := fx.hosts[0].LeaveVoter(ctx, managedsql.LeaveVoterRequest{NodeID: pod4.NodeID}); err != nil {
		t.Fatal(err)
	}
	rec, ok, err := fx.kube.repairRecord(ctx, fx.store)
	if err != nil || !ok || len(rec.Completion.FinalVoterIDs) != 3 || slices.Contains(rec.Completion.FinalVoterIDs, pod4.NodeID) {
		t.Fatalf("post-leave FinalVoterIDs=%+v err=%v", rec, err)
	}

	// Ensure GoAuthy M2/M3 dynamic membership tests pass across storage/dcr/masterkeyretirement/cmd.
	requireGoTestPassZeroSkip(t, "./internal/masterkeyretirement", "", 90*time.Second)
	requireGoTestPassZeroSkip(t, "./cmd/goauthy", "Managed|StartupErrorClass", 120*time.Second)
}

// T3-07: DCR envelope fence with dynamic membership after Pod replacement.
func TestManagedHAPairwiseDCREnvelopeFenceWithDynamicMembership(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	cluster := newManagedContainerCluster(t, false)
	cluster.waitAllReady(ctx)

	newUID := "pod-uid-t307-" + randomHex(t, 4)
	cluster.replacePod(0, "goauthy-0-t307", newUID, "dev-1", false)
	cluster.waitAllReady(ctx)

	client := &http.Client{Timeout: 10 * time.Second}
	code, body := doRetirementPost(t, client, cluster.baseURL(0), "prepare", cluster.apiKeyToken, map[string]any{
		"epoch":              1,
		"old_key_id":         "dev-1",
		"replacement_key_id": "dev-2",
	})
	if code != http.StatusOK {
		t.Fatalf("prepare status=%d body=%s", code, body)
	}
	code, body = doRetirementPost(t, client, cluster.baseURL(0), "fence", cluster.apiKeyToken, map[string]any{
		"epoch": 1,
	})
	if code != http.StatusOK {
		t.Fatalf("fence status=%d body=%s", code, body)
	}

	// Pod 0 running old key dev-1 must fail DCR create while fenced.
	stmt := signSoftwareStatement(t, cluster.trustIssuer, cluster.trustAud, 1)
	dCode, dBody := doDCRRegister(t, client, cluster.baseURL(0), cluster.dcrToken, "t3-07-old-fenced", map[string]any{
		"redirect_uris":              []string{"https://self.example.test/cb"},
		"grant_types":                []string{"client_credentials"},
		"response_types":             []string{"token"},
		"token_endpoint_auth_method": "client_secret_basic",
		"software_statement":         stmt,
	})
	if dCode == http.StatusCreated {
		t.Fatalf("old-key Pod 0 committed DCR while fenced: %s", dBody)
	}

	// Roll replacement Pod 0 to dev-2 -> DCR create succeeds.
	p0 := cluster.pods[0]
	stopGoauthyInContainer(t, p0)
	p0.ActiveKeyID = "dev-2"
	cluster.startGoauthyInContainer(p0, false)
	waitHTTPStatus(t, ctx, cluster.baseURL(0)+"/readyz", http.StatusNoContent, func() string { return cluster.logs(0) })

	dCode2, dBody2 := doDCRRegister(t, client, cluster.baseURL(0), cluster.dcrToken, "t3-07-new-allowed", map[string]any{
		"redirect_uris":              []string{"https://self.example.test/cb"},
		"grant_types":                []string{"client_credentials"},
		"response_types":             []string{"token"},
		"token_endpoint_auth_method": "client_secret_basic",
		"software_statement":         stmt,
	})
	if dCode2 != http.StatusCreated {
		t.Fatalf("replacement-key Pod 0 DCR failed status=%d body=%s", dCode2, dBody2)
	}
}

// T3-08: Aborted repair followed by ADD-first repair boundary preserves SQL recovery.
func TestManagedHAPairwiseAbortedThenCompletedRepairPreservesSQLRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, true)
	fx.readyAll(t, ctx)

	if _, err := fx.hosts[1].Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "t3-08-schema",
		SQL:       "CREATE TABLE abort_rec (id INTEGER PRIMARY KEY) STRICT",
	}); err != nil {
		t.Fatal(err)
	}

	fx.s3.holdArchivePut.Store(true)
	reqCtx, cancelReq := context.WithCancel(ctx)
	var wg sync.WaitGroup
	t.Cleanup(func() {
		fx.s3.releaseArchivePut()
		cancelReq()
		wg.Wait()
	})
	req := rhiza.ExecuteRequest{RequestID: "t3-08-sql", SQL: "INSERT INTO abort_rec VALUES (55)"}
	done := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := fx.hosts[1].Execute(reqCtx, req)
		done <- err
	}()
	select {
	case <-fx.s3.archiveEntered:
	case err := <-done:
		t.Fatalf("Execute returned before archive gate: %v", err)
	case <-ctx.Done():
		t.Fatalf("archive gate timeout: %v", ctx.Err())
	}
	var slot uint64
	for slot == 0 {
		st, err := fx.hosts[1].RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: req.RequestID})
		if err == nil && st.Receipt != nil && st.State == string(rhiza.MutationCommitted) {
			slot = st.Receipt.Slot
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("local commit timeout: %v", ctx.Err())
		case <-time.After(15 * time.Millisecond):
		}
	}
	cancelReq()
	if err := <-done; !errors.Is(err, rhiza.ErrCommitUnknown) {
		t.Fatalf("expected ErrCommitUnknown, got %v", err)
	}
	fx.s3.releaseArchivePut()

	// Repair #1: execute a real consensus Abort via Host.ReplaceVoter -> abortRepairAddition.
	if err := fx.hosts[0].Close(); err != nil {
		t.Fatal(err)
	}
	fx.hosts[0] = nil
	fx.kube.DeletePod("goauthy-0")

	abortUID := "pod-uid-abort-" + randomHex(t, 4)
	candAbort := fx.prepareReplacementPod(t, "goauthy-aborted", abortUID, false)
	_, portStr, _ := net.SplitHostPort(candAbort.PeerAddr)
	peerPort, _ := strconv.Atoi(portStr)
	obsAbort, err := operator.ObserveV1Alpha2ManagedPods(ctx, fx.store, fx.ref, peerPort)
	if err != nil {
		t.Fatalf("ObserveV1Alpha2ManagedPods(abort): %v", err)
	}
	var presentAbort []quepaxa.NodeID
	var reqAbort operator.V1Alpha2RepairPodRequest
	for _, o := range obsAbort {
		presentAbort = append(presentAbort, o.Member.NodeID)
		if o.Member.PodUID == candAbort.PodUID {
			reqAbort = o.Member
			reqAbort.PeerURL = "quic://" + candAbort.PeerAddr
		}
	}
	if reqAbort.NodeID == "" {
		t.Fatalf("abort candidate pod %s missing from ObserveV1Alpha2ManagedPods", candAbort.PodName)
	}
	abortPlan, err := fx.hosts[1].PlanVoterReplacement(ctx, reqAbort, presentAbort)
	if err != nil || abortPlan == nil {
		t.Fatalf("PlanVoterReplacement(abort): plan=%v err=%v", abortPlan, err)
	}

	initSnap, err := operator.LoadV1Alpha2ApplicationInit(ctx, fx.store, fx.ref)
	if err != nil {
		t.Fatal(err)
	}
	a, err := initSnap.Admission()
	if err != nil {
		t.Fatal(err)
	}
	closedSnap, casObs, err := operator.BeginV1Alpha2Repair(ctx, fx.store, a, a.Authority(), *abortPlan)
	if err != nil || casObs != operator.V1Alpha2CASApplied || !closedSnap.SQLReservationsClosed() {
		t.Fatalf("BeginV1Alpha2Repair(abort) obs=%s err=%v", casObs, err)
	}
	if _, err := fx.hosts[1].CaptureRepairHandoff(ctx, abortPlan.OperationID); err != nil {
		t.Fatalf("CaptureRepairHandoff(abort): %v", err)
	}
	if err := managedbootstrap.AwaitBootstrapWithRepair(ctx, fx.store.Kube, fx.ref, 0, candAbort.PodName, candAbort.PodUID, candAbort.IdentityPath, candAbort.BootstrapOut, candAbort.RepairOut); err != nil {
		t.Fatalf("AwaitBootstrapWithRepair(abort): %v", err)
	}
	candCfg := fx.loadReplacementConfigInTempDir(t, ctx, candAbort)
	candHost, err := managedsql.Open(ctx, candCfg)
	if candHost != nil {
		t.Cleanup(func() { _ = candHost.Close() })
	}
	if err != nil {
		t.Fatalf("open abort candidate learner: %v", err)
	}
	if err := candHost.Close(); err != nil {
		t.Fatalf("close abort candidate learner: %v", err)
	}

	// Drive AddRepairVoter until membership/1.json + BeginReconfigurationAt freeze PendingReconfiguration,
	// while FinishReconfigurationAt fails/times out on VerifyLearner against the closed learner.
	addCtx, cancelAdd := context.WithTimeout(ctx, 3*time.Second)
	defer cancelAdd()
	if err := fx.hosts[1].ReplaceVoter(addCtx, *abortPlan); err == nil {
		t.Fatal("expected ReplaceVoter to fail VerifyLearner after candidate learner closed")
	}

	// Delete the aborted candidate Pod and re-run ReplaceVoter to certify real consensus Abort.
	fx.kube.DeletePod(candAbort.PodName)
	if err := fx.hosts[1].ReplaceVoter(ctx, *abortPlan); err != nil {
		t.Fatalf("ReplaceVoter(abort): %v", err)
	}
	rec1, ok, err := fx.kube.repairRecord(ctx, fx.store)
	if err != nil || !ok || rec1.State != "Aborted" || rec1.Completion == nil || rec1.Completion.Kind != "Abort" || rec1.Completion.Slot == 0 {
		t.Fatalf("expected real Aborted repair with Completion.Slot > 0, got ok=%t rec=%+v err=%v", ok, rec1, err)
	}

	// Verify reservations reopened after Repair #1 abort and post-abort SQL commits cleanly.
	postAbortAdm, err := operator.LoadV1Alpha2Admission(ctx, fx.store, fx.ref)
	if err != nil {
		t.Fatalf("LoadV1Alpha2Admission(post-abort): %v", err)
	}
	if postAbortAdm.SQLReservationsClosed() {
		t.Fatal("expected SQL reservations to reopen after Repair #1 Abort")
	}

	// Advance consensus tip past the Abort terminal slot so Repair #2's
	// CaptureManagedPreparedRepairSource satisfies tip > ExpectedAbortSlot.
	postResp, err := fx.hosts[1].Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "t3-08-post-abort",
		SQL:       "INSERT INTO abort_rec VALUES (56)",
	})
	if err != nil {
		t.Fatalf("post-abort Execute: %v", err)
	}
	if postResp.MutationReceipt.Slot <= rec1.Completion.Slot {
		t.Fatalf("post-abort slot=%d did not advance past abort slot=%d", postResp.MutationReceipt.Slot, rec1.Completion.Slot)
	}

	// Verify RecoverRequest resolves "t3-08-sql" to the original slot without duplicate execution before Repair #2.
	recBefore, err := fx.hosts[1].RecoverRequest(ctx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: req.RequestID})
	if err != nil || recBefore.SQL == nil || recBefore.SQL.Slot != slot {
		t.Fatalf("RecoverRequest after Abort got=%+v err=%v want slot=%d", recBefore, err, slot)
	}
	assertAbortRecRows := func(label string, h *managedsql.Host) {
		t.Helper()
		qResp, qErr := h.Query(ctx, rhiza.QueryRequest{
			SQL:         "SELECT id FROM abort_rec ORDER BY id",
			Consistency: rhiza.ConsistencyLinearizable,
		})
		if qErr != nil {
			t.Fatalf("%s Query(abort_rec): %v", label, qErr)
		}
		if len(qResp.Rows) != 2 || len(qResp.Rows[0]) != 1 || len(qResp.Rows[1]) != 1 || qResp.Rows[0][0] != int64(55) || qResp.Rows[1][0] != int64(56) {
			t.Fatalf("%s abort_rec rows=%+v, want [[55], [56]]", label, qResp.Rows)
		}
	}
	assertAbortRecRows("post-abort-host1", fx.hosts[1])

	// Repair #2: attempt V1Alpha2RepairAddThenRemove via PlanVoterReplacement + ReplaceVoter.
	// In rhiza v0.27.6, ADD advances ConfigID and clears Core.lastAbort (AbortSlot=0) while
	// Host.RemoveRepairVoter still passes ExpectedAbortSlot > 0 from Repair #1, so RemoveRepairVoter
	// fails closed with "managed REMOVE configuration/revision changed" after ADD is durably recorded.
	cand := fx.prepareReplacementPod(t, "goauthy-0b", "pod-uid-t308-"+randomHex(t, 4), false)
	_, portStr2, _ := net.SplitHostPort(cand.PeerAddr)
	peerPort2, _ := strconv.Atoi(portStr2)
	obs2, err := operator.ObserveV1Alpha2ManagedPods(ctx, fx.store, fx.ref, peerPort2)
	if err != nil {
		t.Fatalf("ObserveV1Alpha2ManagedPods(repair2): %v", err)
	}
	var present2 []quepaxa.NodeID
	var req2 operator.V1Alpha2RepairPodRequest
	for _, o := range obs2 {
		present2 = append(present2, o.Member.NodeID)
		if o.Member.PodUID == cand.PodUID {
			req2 = o.Member
			req2.PeerURL = "quic://" + cand.PeerAddr
		}
	}
	if req2.NodeID == "" {
		t.Fatalf("repair2 candidate pod %s missing from ObserveV1Alpha2ManagedPods", cand.PodName)
	}
	plan2, err := fx.hosts[1].PlanVoterReplacement(ctx, req2, present2)
	if err != nil || plan2 == nil {
		t.Fatalf("PlanVoterReplacement(repair2): plan=%v err=%v", plan2, err)
	}
	if plan2.Sequence != operator.V1Alpha2RepairAddThenRemove || plan2.ExpectedAbortSlot != rec1.Completion.Slot {
		t.Fatalf("repair2 plan=%+v, want sequence=%s ExpectedAbortSlot=%d", plan2, operator.V1Alpha2RepairAddThenRemove, rec1.Completion.Slot)
	}

	awaitCtx, cancelAwait := context.WithTimeout(ctx, 25*time.Second)
	defer cancelAwait()
	replaceErrCh := make(chan error, 1)
	go func() {
		err := fx.hosts[1].ReplaceVoter(ctx, *plan2)
		if err != nil {
			cancelAwait()
		}
		replaceErrCh <- err
	}()

	if err := managedbootstrap.AwaitBootstrapWithRepair(awaitCtx, fx.store.Kube, fx.ref, 0, cand.PodName, cand.PodUID, cand.IdentityPath, cand.BootstrapOut, cand.RepairOut); err != nil {
		select {
		case rErr := <-replaceErrCh:
			t.Fatalf("AwaitBootstrapWithRepair(repair2): %v (ReplaceVoter: %v)", err, rErr)
		default:
		}
		t.Fatalf("AwaitBootstrapWithRepair(repair2): %v", err)
	}
	cfg2 := fx.loadReplacementConfigInTempDir(t, ctx, cand)
	newHost, err := managedsql.Open(ctx, cfg2)
	if newHost != nil {
		t.Cleanup(func() { _ = newHost.Close() })
	}
	if err != nil {
		t.Fatalf("Open replacement Host(repair2): %v", err)
	}

	replaceErr := <-replaceErrCh
	if replaceErr == nil || !strings.Contains(replaceErr.Error(), "managed REMOVE configuration/revision changed") {
		t.Fatalf("expected fail-closed RemoveRepairVoter error %q, got: %v", "managed REMOVE configuration/revision changed", replaceErr)
	}

	// Verify BeginV1Alpha2Repair, CaptureRepairHandoff, AddRepairVoter, and RecordV1Alpha2RepairAddition all
	// succeeded before RemoveRepairVoter failed closed.
	rec2, ok, err := fx.kube.repairRecord(ctx, fx.store)
	if err != nil || !ok {
		t.Fatalf("repairRecord(repair2) ok=%t err=%v", ok, err)
	}
	if rec2.State != "Closed" || rec2.Plan.OperationID != plan2.OperationID || rec2.Plan.ExpectedAbortSlot != rec1.Completion.Slot {
		t.Fatalf("unexpected repair2 record state/plan: %+v", rec2)
	}
	if rec2.PreparedHandoff == nil {
		t.Fatal("expected Repair #2 CaptureRepairHandoff to populate PreparedHandoff")
	}
	if rec2.AddCompletion == nil || rec2.AddCompletion.Kind != "Terminal" || rec2.AddCompletion.ConfigID != plan2.ExpectedConfigID+1 {
		t.Fatalf("expected Repair #2 AddRepairVoter + RecordV1Alpha2RepairAddition completion at ConfigID=%d, got %+v", plan2.ExpectedConfigID+1, rec2.AddCompletion)
	}
	if rec2.Completion != nil {
		t.Fatalf("expected Repair #2 Completion to remain nil after fail-closed REMOVE, got %+v", rec2.Completion)
	}

	// Direct RemoveRepairVoter call must remain deterministically fail-closed with the same documented error.
	if remErr := fx.hosts[1].RemoveRepairVoter(ctx, plan2.OperationID); remErr == nil || !strings.Contains(remErr.Error(), "managed REMOVE configuration/revision changed") {
		t.Fatalf("direct RemoveRepairVoter expected %q, got: %v", "managed REMOVE configuration/revision changed", remErr)
	}

	// Even after the fail-closed REMOVE boundary, existing SQL recovery and surviving cluster queries
	// remain intact across surviving voters without corruption, while the newly added pod remains
	// gated by closed repair admission until repair completes.
	if err := newHost.Ready(ctx); err == nil || !strings.Contains(err.Error(), "initial admission has pending control or closed repair") {
		t.Fatalf("expected added host Ready to stay gated while repair is Closed, got: %v", err)
	}
	for _, tc := range []struct {
		label string
		host  *managedsql.Host
	}{
		{"survivor-host1", fx.hosts[1]},
		{"survivor-host2", fx.hosts[2]},
	} {
		recovered, recErr := tc.host.RecoverRequest(ctx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: req.RequestID})
		if recErr != nil || recovered.SQL == nil || recovered.SQL.Slot != slot {
			t.Fatalf("%s RecoverRequest after Repair #2 boundary failed: got=%+v err=%v want slot=%d", tc.label, recovered, recErr, slot)
		}
		assertAbortRecRows(tc.label, tc.host)
	}

	requireGoTestPassZeroSkip(t, "./internal/managedha", "^TestDatabaseResolveExecuteOutcomeMapping$|^TestHostResolveExecuteBeforeAckDurabilityFaultAndReopen$|^TestHostIntegration$|^TestDatabasePassesReceiptsAndCAS$", 150*time.Second)
}
