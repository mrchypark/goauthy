//go:build e2e

package managedha_e2e_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/apikey"
	"github.com/mrchypark/goauthy/internal/dcr"
	"github.com/mrchypark/goauthy/internal/masterkeyretirement"
	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/operator"
)

// T1-R2-01
func TestManagedHAR2LocalNodeIDDerivedFromPodUID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	cluster := newManagedContainerCluster(t, false)
	cluster.waitAllReady(ctx)

	admission, err := operator.LoadV1Alpha2Admission(ctx, cluster.store, cluster.ref)
	if err != nil {
		t.Fatalf("LoadV1Alpha2Admission: %v", err)
	}
	snap, err := cluster.store.Load(ctx, cluster.ref)
	if err != nil {
		t.Fatalf("Load cluster status: %v", err)
	}
	bp, err := snap.BootstrapPlan()
	if err != nil {
		t.Fatalf("BootstrapPlan: %v", err)
	}
	wantIDs := make([]string, 0, 3)
	for i, p := range cluster.pods {
		derived := managedNodeID(t, p.PodUID)
		if string(derived) == p.Name || string(derived) == p.PodUID {
			t.Fatalf("derived node ID must not equal pod name or raw pod UID: %s", derived)
		}
		if bp.Members[i].Member.ID != derived {
			t.Fatalf("bootstrap member[%d]=%s want %s", i, bp.Members[i].Member.ID, derived)
		}
		wantIDs = append(wantIDs, string(derived))
	}
	_ = admission

	client := &http.Client{Timeout: 10 * time.Second}
	code, body := doRetirementPost(t, client, cluster.baseURL(0), "prepare", cluster.apiKeyToken, map[string]any{
		"epoch":              1,
		"old_key_id":         "dev-1",
		"replacement_key_id": "dev-2",
	})
	if code != http.StatusOK {
		t.Fatalf("POST prepare status=%d body=%s", code, body)
	}
	var barrier retirementBarrierJSON
	if err := json.Unmarshal(body, &barrier); err != nil {
		t.Fatal(err)
	}
	slices.Sort(wantIDs)
	gotIDs := slices.Clone(barrier.Membership)
	slices.Sort(gotIDs)
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("retirement membership=%v, want derived PodUID node IDs %v", gotIDs, wantIDs)
	}
}

// T1-R2-02
func TestManagedHAR2DCRSoftwareStatementTrustInitialAndCheck(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	cluster := newManagedContainerCluster(t, false)
	cluster.waitAllReady(ctx)

	client := &http.Client{Timeout: 10 * time.Second}
	stmt := signSoftwareStatement(t, cluster.trustIssuer, cluster.trustAud, 1)
	code, body := doDCRRegister(t, client, cluster.baseURL(0), cluster.dcrToken, "t1-r2-02-create", map[string]any{
		"redirect_uris":              []string{"https://self.example.test/cb"},
		"grant_types":                []string{"client_credentials"},
		"response_types":             []string{"token"},
		"token_endpoint_auth_method": "client_secret_basic",
		"client_name":                "Self",
		"software_statement":         stmt,
	})
	if code != http.StatusCreated {
		t.Fatalf("DCR register status=%d body=%s", code, body)
	}
	var reg dcrRegistration
	if err := json.Unmarshal(body, &reg); err != nil || reg.ClientID == "" || reg.RegistrationAccessToken == "" {
		t.Fatalf("invalid DCR response: %s (%v)", body, err)
	}

	for i := range cluster.pods {
		waitHTTPStatus(t, ctx, cluster.baseURL(i)+"/readyz", http.StatusNoContent, nil)
		getCode, getBody := doDCRGet(t, client, cluster.baseURL(i), reg.ClientID, reg.RegistrationAccessToken)
		if getCode != http.StatusOK {
			t.Fatalf("pod %d GET registration status=%d body=%s", i, getCode, getBody)
		}
	}
}

// T1-R2-03
func TestManagedHAR2DCRTrustSurvivesPodReplacement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	cluster := newManagedContainerCluster(t, false)
	cluster.waitAllReady(ctx)

	newUID := "pod-uid-0b-" + randomHex(t, 4)
	cluster.replacePod(0, "goauthy-0b", newUID, "dev-1", false)
	cluster.waitAllReady(ctx)

	client := &http.Client{Timeout: 10 * time.Second}
	stmt := signSoftwareStatement(t, cluster.trustIssuer, cluster.trustAud, 1)
	code, body := doDCRRegister(t, client, cluster.baseURL(0), cluster.dcrToken, "t1-r2-03-post-replace", map[string]any{
		"redirect_uris":              []string{"https://self.example.test/cb"},
		"grant_types":                []string{"client_credentials"},
		"response_types":             []string{"token"},
		"token_endpoint_auth_method": "client_secret_basic",
		"software_statement":         stmt,
	})
	if code != http.StatusCreated {
		t.Fatalf("post-replacement DCR register on pod 0 status=%d body=%s", code, body)
	}
}

// T1-R2-04
func TestManagedHAR2MasterKeyRetirementDynamicPrepareFenceReady(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// Part 1: Live container cluster checks — prepare (dynamic membership), fence
	// (old-key DCR rejection, dev-1 startup denial vs dev-2 startup acceptance,
	// 409 on ready before attestations), and abort + chained epoch 2 prepare.
	cluster := newManagedContainerCluster(t, false)
	cluster.waitAllReady(ctx)

	wantMembers := []string{
		string(cluster.pods[0].NodeID),
		string(cluster.pods[1].NodeID),
		string(cluster.pods[2].NodeID),
	}
	slices.Sort(wantMembers)

	client := &http.Client{Timeout: 10 * time.Second}
	code, body := doRetirementPost(t, client, cluster.baseURL(0), "prepare", cluster.apiKeyToken, map[string]any{
		"epoch":              1,
		"old_key_id":         "dev-1",
		"replacement_key_id": "dev-2",
	})
	if code != http.StatusOK {
		t.Fatalf("prepare status=%d body=%s", code, body)
	}
	var prepBarrier retirementBarrierJSON
	if err := json.Unmarshal(body, &prepBarrier); err != nil {
		t.Fatal(err)
	}
	gotMembers := slices.Clone(prepBarrier.Membership)
	slices.Sort(gotMembers)
	if !slices.Equal(gotMembers, wantMembers) {
		t.Fatalf("prepare membership=%v, want %v", gotMembers, wantMembers)
	}

	code, body = doRetirementPost(t, client, cluster.baseURL(0), "fence", cluster.apiKeyToken, map[string]any{
		"epoch": 1,
	})
	if code != http.StatusOK {
		t.Fatalf("fence status=%d body=%s", code, body)
	}

	// Old-key (dev-1) DCR registration must be rejected while fenced.
	stmt := signSoftwareStatement(t, cluster.trustIssuer, cluster.trustAud, 1)
	dcrCode, dcrBody := doDCRRegister(t, client, cluster.baseURL(0), cluster.dcrToken, "t1-r2-04-fenced-dcr", map[string]any{
		"redirect_uris":              []string{"https://self.example.test/cb"},
		"grant_types":                []string{"client_credentials"},
		"response_types":             []string{"token"},
		"token_endpoint_auth_method": "client_secret_basic",
		"software_statement":         stmt,
	})
	if dcrCode == http.StatusCreated {
		t.Fatalf("old-key dev-1 DCR write unexpectedly succeeded after fence: %s", dcrBody)
	}

	// Restarting Pod 0 with fenced old key dev-1 must fail startup admission.
	p0 := cluster.pods[0]
	stopGoauthyInContainer(t, p0)
	p0.ActiveKeyID = "dev-1"
	out0 := runGoauthyExpectNonZeroInContainer(t, p0, nil, 30*time.Second)
	if !strings.Contains(out0, "master-key runtime admission denied") {
		t.Fatalf("expected master-key runtime admission denial for dev-1 after fence, output:\n%s", out0)
	}

	// Roll all 3 containers cleanly to replacement key dev-2 -> startup accepted.
	p0.ActiveKeyID = "dev-2"
	cluster.startGoauthyInContainer(p0, false)
	for _, idx := range []int{1, 2} {
		p := cluster.pods[idx]
		stopGoauthyInContainer(t, p)
		p.ActiveKeyID = "dev-2"
		cluster.startGoauthyInContainer(p, false)
	}
	cluster.waitAllReady(ctx)

	// Live worker attestations are gated by the 90-day retention window, so ready must return 409.
	code, body = doRetirementPost(t, client, cluster.baseURL(0), "ready", cluster.apiKeyToken, map[string]any{
		"epoch": 1,
	})
	if code != http.StatusConflict {
		t.Fatalf("ready before attestations status=%d body=%s, want 409", code, body)
	}

	// Verify abort and chained epoch 2 prepare with dynamic membership.
	code, body = doRetirementPost(t, client, cluster.baseURL(0), "abort", cluster.apiKeyToken, map[string]any{
		"epoch": 1,
	})
	if code != http.StatusOK {
		t.Fatalf("abort status=%d body=%s", code, body)
	}
	var abortedBarrier retirementBarrierJSON
	if err := json.Unmarshal(body, &abortedBarrier); err != nil || abortedBarrier.State != "aborted" {
		t.Fatalf("expected state=aborted, got %s (%v)", body, err)
	}
	code, body = doRetirementPost(t, client, cluster.baseURL(0), "prepare", cluster.apiKeyToken, map[string]any{
		"epoch":              2,
		"old_key_id":         "dev-1",
		"replacement_key_id": "dev-2",
	})
	if code != http.StatusOK {
		t.Fatalf("chained epoch 2 prepare status=%d body=%s", code, body)
	}
	var epoch2Barrier retirementBarrierJSON
	if err := json.Unmarshal(body, &epoch2Barrier); err != nil || epoch2Barrier.Epoch != 2 || epoch2Barrier.State != "prepared" {
		t.Fatalf("unexpected epoch 2 prepare barrier: %s (%v)", body, err)
	}

	// Part 2: Verify attest -> ready transition with dynamic membership on a 3-node managedClusterFixture.
	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, false)
	fx.readyAll(t, ctx)
	db := managedHostDB{host: fx.hosts[0]}
	if err := storage.Migrate(ctx, db); err != nil {
		t.Fatalf("storage.Migrate: %v", err)
	}
	keys, err := apikey.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	_, opToken, err := keys.Create(ctx, nil, apikey.Request{
		Name:   "retirement-op",
		Access: []apikey.Access{{Group: "Secrets", AccessRights: []apikey.Right{apikey.Read, apikey.Create, apikey.Update, apikey.Delete}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	memberIDs := []string{
		string(fx.configs[0].Runtime.NodeID),
		string(fx.configs[1].Runtime.NodeID),
		string(fx.configs[2].Runtime.NodeID),
	}
	retHandler := masterkeyretirement.NewHandler(db, keys, memberIDs)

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
	for i, nodeID := range memberIDs {
		if _, err := storage.AttestMasterKeyRetirement(ctx, db, storage.MasterKeyRetirementAttestationRequest{
			Epoch:               1,
			NodeID:              nodeID,
			BootID:              fmt.Sprintf("boot-%d-%s", i, randomHex(t, 4)),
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
		t.Fatalf("ready status=%d body=%s", readyRec.Code, readyRec.Body.String())
	}
	var readyBarrier retirementBarrierJSON
	if err := json.Unmarshal(readyRec.Body.Bytes(), &readyBarrier); err != nil || readyBarrier.State != "ready" {
		t.Fatalf("expected state=ready, got %s (%v)", readyRec.Body.String(), err)
	}

	// Part 3: Verify cmd/goauthy retirement worker clock-advance path passes with 0 skips.
	requireGoTestPassZeroSkip(t, "./cmd/goauthy", "MasterKeyRetirementWorker|MasterKeyRetirementWaitsForPasswordlessCookieLifetime", 120*time.Second)
}

// T1-R2-05
func TestManagedHAR2RetirementMembershipReflectsPostReplacementVoters(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	cluster := newManagedContainerCluster(t, false)
	cluster.waitAllReady(ctx)

	oldNodeID := string(cluster.pods[0].NodeID)
	newUID := "pod-uid-0b-" + randomHex(t, 4)
	newNodeID := string(managedNodeID(t, newUID))
	cluster.replacePod(0, "goauthy-0b", newUID, "dev-1", false)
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
	var barrier retirementBarrierJSON
	if err := json.Unmarshal(body, &barrier); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(barrier.Membership, oldNodeID) {
		t.Fatalf("barrier membership still contains replaced node %s: %v", oldNodeID, barrier.Membership)
	}
	if !slices.Contains(barrier.Membership, newNodeID) {
		t.Fatalf("barrier membership missing replacement node %s: %v", newNodeID, barrier.Membership)
	}
}

// T1-R2-06
func TestManagedHAR2EmbeddedModePreservesOneOrThreeGuardrails(t *testing.T) {
	requireGoTestPassZeroSkip(t, "./internal/storage", "^TestDCRSoftwareStatementTrustFencesExactTopologies$", 90*time.Second)
	requireGoTestPassZeroSkip(t, "./internal/masterkeyretirement", "", 90*time.Second)
	requireGoTestPassZeroSkip(t, "./internal/dcr", "^TestResponseEnvelopeWritersRespectRetirementFence$", 90*time.Second)
}

// T2-R2-01
func TestManagedHAR2BoundaryClosedRepairGatesDCRAndRetirement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	cluster := newManagedContainerCluster(t, false)
	cluster.waitAllReady(ctx)

	// Force RhizaCluster into a Closed repair state before running DCR & retirement mutations.
	initSnap, err := operator.LoadV1Alpha2ApplicationInit(ctx, cluster.store, cluster.ref)
	if err != nil {
		t.Fatal(err)
	}
	a, err := initSnap.Admission()
	if err != nil {
		t.Fatal(err)
	}
	candPodUID := "pod-uid-gate-" + randomHex(t, 4)
	candPod := cluster.createContainerPod("goauthy-gate", candPodUID, cluster.pods[0].RuntimeDir, false, "dev-1")
	cluster.runPrepareIdentity(candPod)
	candKey := cluster.readPodPrepareKey(candPod)

	finalVoters := []rhiza.NodeID{cluster.pods[0].NodeID, cluster.pods[1].NodeID, candPod.NodeID}
	slices.Sort(finalVoters)
	plan := operator.V1Alpha2RepairPlan{
		Sequence:            operator.V1Alpha2RepairAddThenRemove,
		OperationID:         "gate-" + randomHex(t, 4),
		ClusterUID:          cluster.ref.UID,
		Generation:          a.Authority().Generation,
		DeploymentUID:       cluster.kube.depUID,
		StorageID:           a.Authority().Binding.StorageID,
		ExpectedConfigID:    1,
		ExpectedAbortSlot:   0,
		OldNodeID:           cluster.pods[2].NodeID,
		OldWALIdentity:      strings.Repeat("1", 64),
		BootstrapPlanDigest: initSnap.Assignment().Plan.BootstrapPlanDigest,
		Replacement: operator.V1Alpha2RepairMember{
			PodName:   candPod.Name,
			PodUID:    candPod.PodUID,
			NodeID:    candPod.NodeID,
			PublicKey: candKey,
			PeerURL:   fmt.Sprintf("quic://%s:%d", candPod.IP, cluster.peerPort),
		},
		FinalVoterIDs: finalVoters,
	}
	if _, obs, err := operator.BeginV1Alpha2Repair(ctx, cluster.store, a, a.Authority(), plan); err != nil || obs != operator.V1Alpha2CASApplied {
		t.Fatalf("BeginV1Alpha2Repair obs=%s err=%v", obs, err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	stmt := signSoftwareStatement(t, cluster.trustIssuer, cluster.trustAud, 1)
	dcrCode, dcrBody := doDCRRegister(t, client, cluster.baseURL(0), cluster.dcrToken, "t2-r2-01-gated", map[string]any{
		"redirect_uris":              []string{"https://self.example.test/cb"},
		"grant_types":                []string{"client_credentials"},
		"response_types":             []string{"token"},
		"token_endpoint_auth_method": "client_secret_basic",
		"software_statement":         stmt,
	})
	if dcrCode == http.StatusCreated {
		t.Fatalf("DCR registration unexpectedly succeeded while repair is Closed: %s", dcrBody)
	}

	retCode, retBody := doRetirementPost(t, client, cluster.baseURL(0), "prepare", cluster.apiKeyToken, map[string]any{
		"epoch":              1,
		"old_key_id":         "dev-1",
		"replacement_key_id": "dev-2",
	})
	if retCode == http.StatusOK {
		t.Fatalf("retirement prepare unexpectedly succeeded while repair is Closed: %s", retBody)
	}
}

// T2-R2-02
func TestManagedHAR2BoundaryDCRConfigDigestImmutability(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "dcr-imm", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := storage.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}

	sumA := sha256.Sum256([]byte("policy-a"))
	sumB := sha256.Sum256([]byte("policy-b"))
	digA := base64.RawURLEncoding.EncodeToString(sumA[:])
	digB := base64.RawURLEncoding.EncodeToString(sumB[:])

	if err := storage.EnsureDCRSoftwareStatementTrust(ctx, db, digA, []string{"n0", "n1", "n2"}); err != nil {
		t.Fatalf("Ensure initial trust: %v", err)
	}
	if err := storage.EnsureDCRSoftwareStatementTrust(ctx, db, digB, []string{"n0", "n1", "n2"}); !errors.Is(err, storage.ErrDCRSoftwareStatementTrustMismatch) {
		t.Fatalf("Ensure with mutated config_digest err=%v, want ErrDCRSoftwareStatementTrustMismatch", err)
	}
	if err := storage.CheckDCRSoftwareStatementTrust(ctx, db, digB, []string{"n0", "n1", "n2"}); !errors.Is(err, storage.ErrDCRSoftwareStatementTrustMismatch) {
		t.Fatalf("Check with mutated config_digest err=%v, want ErrDCRSoftwareStatementTrustMismatch", err)
	}
	if err := storage.CheckDCRSoftwareStatementTrust(ctx, db, digA, []string{"n0", "n1", "n2"}); err != nil {
		t.Fatalf("original config_digest was mutated: %v", err)
	}
}

// T2-R2-03
func TestManagedHAR2BoundaryStaleBootIDAttestationRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "boot-check", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := storage.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}

	now := time.UnixMilli(1_900_000_000_000).UTC()
	members := []string{"n0", "n1", "n2"}
	if _, err := storage.PrepareMasterKeyRetirement(ctx, db, storage.MasterKeyRetirementPrepareRequest{
		Epoch: 1, OldKeyID: "k1", ReplacementKeyID: "k2", MemberIDs: members, PreparedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.FenceMasterKeyRetirement(ctx, db, 1, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}

	if _, err := storage.AttestMasterKeyRetirement(ctx, db, storage.MasterKeyRetirementAttestationRequest{
		Epoch: 1, NodeID: "n0", BootID: "boot-1", ActiveKeyID: "k2", AttestationSequence: 2, AttestedAt: now.Add(2 * time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	// Stale AttestationSequence <= 2 for n0 must fail closed.
	if _, err := storage.AttestMasterKeyRetirement(ctx, db, storage.MasterKeyRetirementAttestationRequest{
		Epoch: 1, NodeID: "n0", BootID: "boot-1", ActiveKeyID: "k2", AttestationSequence: 1, AttestedAt: now.Add(3 * time.Second),
	}); err == nil {
		t.Fatal("stale AttestationSequence unexpectedly accepted")
	}
	// Colliding BootID from another node must fail closed.
	if _, err := storage.AttestMasterKeyRetirement(ctx, db, storage.MasterKeyRetirementAttestationRequest{
		Epoch: 1, NodeID: "n1", BootID: "boot-1", ActiveKeyID: "k2", AttestationSequence: 1, AttestedAt: now.Add(3 * time.Second),
	}); err == nil {
		t.Fatal("duplicate BootID across nodes unexpectedly accepted")
	}
	if _, err := storage.ReadyMasterKeyRetirement(ctx, db, 1, now.Add(4*time.Second)); err == nil {
		t.Fatal("Ready unexpectedly succeeded without all 3 distinct fresh attestations")
	}
}

// T2-R2-04
func TestManagedHAR2BoundaryRevokedAPIKeyRejectedAtCommit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "revoked-key", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := storage.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}

	keys, err := apikey.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := keys.Create(ctx, nil, apikey.Request{
		Name:   "operator",
		Access: []apikey.Access{{Group: "Secrets", AccessRights: []apikey.Right{apikey.Read, apikey.Create, apikey.Update, apikey.Delete}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := masterkeyretirement.NewHandler(db, keys, []string{"n0"})

	req := httptest.NewRequest(http.MethodPost, retirementBasePath+"/prepare", strings.NewReader(`{"epoch":1,"old_key_id":"k1","replacement_key_id":"k2"}`))
	req.Header.Set("Authorization", "API-Key "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("initial prepare status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Revoke key access before fence/ready/abort.
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{
		RequestID: "revoke-op-key",
		SQL:       `DELETE FROM api_key_access WHERE key_name=?`,
		Args:      []any{"operator"},
	}); err != nil {
		t.Fatal(err)
	}

	for _, action := range []string{"fence", "ready", "abort"} {
		r := httptest.NewRequest(http.MethodPost, retirementBasePath+"/"+action, strings.NewReader(`{"epoch":1}`))
		r.Header.Set("Authorization", "API-Key "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("revoked key POST %s status=%d, want 403", action, w.Code)
		}
	}
}

// T2-R2-05
func TestManagedHAR2BoundaryUnauthorizedDCRAndRetirementActions(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "unauth-check", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := storage.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}

	keys, err := apikey.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	_, readOnlyToken, err := keys.Create(ctx, nil, apikey.Request{
		Name:   "reader",
		Access: []apikey.Access{{Group: "Secrets", AccessRights: []apikey.Right{apikey.Read}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	retHandler := masterkeyretirement.NewHandler(db, keys, []string{"n0"})

	// Cross-site Sec-Fetch-Site must be 403.
	rCross := httptest.NewRequest(http.MethodGet, retirementBasePath, nil)
	rCross.Header.Set("Authorization", "API-Key "+readOnlyToken)
	rCross.Header.Set("Sec-Fetch-Site", "cross-site")
	wCross := httptest.NewRecorder()
	retHandler.ServeHTTP(wCross, rCross)
	if wCross.Code != http.StatusForbidden {
		t.Fatalf("cross-site status=%d, want 403", wCross.Code)
	}

	// Read-only key cannot prepare (403).
	rPrep := httptest.NewRequest(http.MethodPost, retirementBasePath+"/prepare", strings.NewReader(`{"epoch":1,"old_key_id":"k1","replacement_key_id":"k2"}`))
	rPrep.Header.Set("Authorization", "API-Key "+readOnlyToken)
	rPrep.Header.Set("Content-Type", "application/json")
	wPrep := httptest.NewRecorder()
	retHandler.ServeHTTP(wPrep, rPrep)
	if wPrep.Code != http.StatusForbidden {
		t.Fatalf("read-only prepare status=%d, want 403", wPrep.Code)
	}

	// Missing auth -> 401.
	rNoAuth := httptest.NewRequest(http.MethodGet, retirementBasePath, nil)
	wNoAuth := httptest.NewRecorder()
	retHandler.ServeHTTP(wNoAuth, rNoAuth)
	if wNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d, want 401", wNoAuth.Code)
	}

	// DCR wrong bearer -> 401; missing Idempotency-Key -> 400.
	keyDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(keyDir, "k1"), []byte("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyring, err := oidc.LoadKeyring(keyDir, "k1")
	if err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}
	globalBearer := "0123456789abcdef0123456789abcdef"
	dcrHandler, err := dcr.NewHandler(dcr.NewStore(db, dcr.Config{Keyring: keyring}), "https://id.example.test", globalBearer)
	if err != nil {
		t.Fatalf("dcr.NewHandler: %v", err)
	}
	dcrPayload := `{"redirect_uris":["https://rp.example.test/callback"],"grant_types":["authorization_code"],"response_types":["code"],"token_endpoint_auth_method":"none","client_name":"Unauth Check"}`

	rWrongBearer := httptest.NewRequest(http.MethodPost, dcrRegisterPath, strings.NewReader(dcrPayload))
	rWrongBearer.Header.Set("Authorization", "Bearer wrong-token")
	rWrongBearer.Header.Set("Content-Type", "application/json")
	rWrongBearer.Header.Set("Idempotency-Key", "t2-r2-05-wrong-bearer")
	wWrongBearer := httptest.NewRecorder()
	dcrHandler.ServeHTTP(wWrongBearer, rWrongBearer)
	if wWrongBearer.Code != http.StatusUnauthorized {
		t.Fatalf("DCR wrong bearer status=%d body=%s, want 401", wWrongBearer.Code, wWrongBearer.Body.String())
	}

	rMissingKey := httptest.NewRequest(http.MethodPost, dcrRegisterPath, strings.NewReader(dcrPayload))
	rMissingKey.Header.Set("Authorization", "Bearer "+globalBearer)
	rMissingKey.Header.Set("Content-Type", "application/json")
	wMissingKey := httptest.NewRecorder()
	dcrHandler.ServeHTTP(wMissingKey, rMissingKey)
	if wMissingKey.Code != http.StatusBadRequest {
		t.Fatalf("DCR missing Idempotency-Key status=%d body=%s, want 400", wMissingKey.Code, wMissingKey.Body.String())
	}
}

// T2-R2-06
func TestManagedHAR2BoundaryActiveRetirementBlocksUnsafeMembershipAndOldKeyWrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	cluster := newManagedContainerCluster(t, false)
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

	// Old-key writer (dev-1) must fail closed on DCR write after fence.
	stmt := signSoftwareStatement(t, cluster.trustIssuer, cluster.trustAud, 1)
	dcrCode, dcrBody := doDCRRegister(t, client, cluster.baseURL(0), cluster.dcrToken, "t2-r2-06-fenced", map[string]any{
		"redirect_uris":              []string{"https://self.example.test/cb"},
		"grant_types":                []string{"client_credentials"},
		"response_types":             []string{"token"},
		"token_endpoint_auth_method": "client_secret_basic",
		"software_statement":         stmt,
	})
	if dcrCode == http.StatusCreated {
		t.Fatalf("old-key dev-1 DCR write succeeded after fence: %s", dcrBody)
	}

	// Ready without fresh dev-2 attestations from all 3 members must return 409 Conflict.
	rCode, rBody := doRetirementPost(t, client, cluster.baseURL(0), "ready", cluster.apiKeyToken, map[string]any{
		"epoch": 1,
	})
	if rCode != http.StatusConflict {
		t.Fatalf("ready before attestations status=%d body=%s, want 409", rCode, rBody)
	}
}

// T2-R2-07
func TestManagedHAR2BoundaryAbortedRepairHistoryAfterPriorCompletedRepair(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	cluster := newManagedContainerCluster(t, false)
	cluster.waitAllReady(ctx)

	// Perform Repair #1 (Pod 0 replacement -> Completed).
	uid1 := "pod-uid-0b-" + randomHex(t, 4)
	cluster.replacePod(0, "goauthy-0b", uid1, "dev-1", false)
	cluster.waitAllReady(ctx)

	// Simulate an aborted Repair #2 in RhizaCluster status after the prior Completed repair.
	initSnap, err := operator.LoadV1Alpha2ApplicationInit(ctx, cluster.store, cluster.ref)
	if err != nil {
		t.Fatal(err)
	}
	a, err := initSnap.Admission()
	if err != nil {
		t.Fatal(err)
	}
	expectedConfigID := uint64(1)
	expectedAbortSlot := uint64(0)
	if prev, ok := a.Repair(); ok && prev.Completion != nil {
		expectedConfigID = prev.Completion.ConfigID
		expectedAbortSlot = prev.Completion.Slot
	}
	candUID := "pod-uid-abort-" + randomHex(t, 4)
	candPod := cluster.createContainerPod("goauthy-abort", candUID, cluster.pods[0].RuntimeDir, false, "dev-1")
	cluster.runPrepareIdentity(candPod)
	candKey := cluster.readPodPrepareKey(candPod)
	candNodeID := candPod.NodeID

	finalVoters := []rhiza.NodeID{cluster.pods[0].NodeID, cluster.pods[1].NodeID, candNodeID}
	slices.Sort(finalVoters)
	abortPlan := operator.V1Alpha2RepairPlan{
		Sequence:            operator.V1Alpha2RepairAddThenRemove,
		OperationID:         "abort-" + randomHex(t, 4),
		ClusterUID:          cluster.ref.UID,
		Generation:          a.Authority().Generation,
		DeploymentUID:       cluster.kube.depUID,
		StorageID:           a.Authority().Binding.StorageID,
		ExpectedConfigID:    expectedConfigID,
		ExpectedAbortSlot:   expectedAbortSlot,
		OldNodeID:           cluster.pods[2].NodeID,
		OldWALIdentity:      strings.Repeat("1", 64),
		BootstrapPlanDigest: initSnap.Assignment().Plan.BootstrapPlanDigest,
		Replacement: operator.V1Alpha2RepairMember{
			PodName:   candPod.Name,
			PodUID:    candPod.PodUID,
			NodeID:    candNodeID,
			PublicKey: candKey,
			PeerURL:   fmt.Sprintf("quic://%s:%d", candPod.IP, cluster.peerPort),
		},
		FinalVoterIDs: finalVoters,
	}
	closedSnap, obs, err := operator.BeginV1Alpha2Repair(ctx, cluster.store, a, a.Authority(), abortPlan)
	if err != nil || obs != operator.V1Alpha2CASApplied {
		t.Fatalf("BeginV1Alpha2Repair obs=%s err=%v", obs, err)
	}
	_, obs, err = operator.FinishV1Alpha2Repair(ctx, cluster.store, closedSnap, a.Authority(), operator.V1Alpha2RepairCompletion{
		OperationID:       abortPlan.OperationID,
		PlanDigest:        abortPlan.Digest(),
		ExpectedConfigID:  abortPlan.ExpectedConfigID,
		ExpectedAbortSlot: abortPlan.ExpectedAbortSlot,
		Kind:              "Abort",
		ConfigID:          abortPlan.ExpectedConfigID,
		Slot:              abortPlan.ExpectedAbortSlot + 1,
		Hash:              strings.Repeat("a", 64),
		FinalVoterIDs:     nil,
	})
	if err != nil || obs != operator.V1Alpha2CASApplied {
		t.Fatalf("FinishV1Alpha2Repair(Abort) obs=%s err=%v", obs, err)
	}
	cluster.kube.DeletePod(candPod.Name)

	// Authoritative membership must still reflect the 3 live voters (NOT the aborted candidate), and /readyz & DCR & retirement must work.
	cluster.waitAllReady(ctx)
	client := &http.Client{Timeout: 10 * time.Second}
	code, body := doRetirementPost(t, client, cluster.baseURL(0), "prepare", cluster.apiKeyToken, map[string]any{
		"epoch":              1,
		"old_key_id":         "dev-1",
		"replacement_key_id": "dev-2",
	})
	if code != http.StatusOK {
		t.Fatalf("prepare after Aborted repair status=%d body=%s", code, body)
	}
	var barrier retirementBarrierJSON
	if err := json.Unmarshal(body, &barrier); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(barrier.Membership, string(candNodeID)) {
		t.Fatalf("aborted candidate %s leaked into membership: %v", candNodeID, barrier.Membership)
	}
	if !slices.Contains(barrier.Membership, string(cluster.pods[0].NodeID)) {
		t.Fatalf("live replacement voter %s missing from membership: %v", cluster.pods[0].NodeID, barrier.Membership)
	}
}
