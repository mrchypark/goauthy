package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/passkey"
	"github.com/mrchypark/goauthy/internal/recovery"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestNewMasterKeyBootIDFromIsRandomAndFailsClosed(t *testing.T) {
	t.Parallel()
	one, err := newMasterKeyBootIDFrom(bytes.NewReader(bytes.Repeat([]byte{1}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	two, err := newMasterKeyBootIDFrom(bytes.NewReader(bytes.Repeat([]byte{2}, 32)))
	if err != nil || one == two {
		t.Fatalf("boot IDs=%q/%q err=%v", one, two, err)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(one)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("boot ID=%q decoded=%d err=%v", one, len(decoded), err)
	}
	if _, err := newMasterKeyBootIDFrom(bytes.NewReader([]byte{1})); err == nil {
		t.Fatal("short random source accepted")
	}
}

func TestAdmitMasterKeyRuntimeFencesOldAndAllowsReplacement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := retirementCmdDB(t, true)
	old := retirementCmdKeyring(t, "key-a")
	replacement := retirementCmdKeyring(t, "key-b")
	if err := admitMasterKeyRuntime(ctx, db, old); err != nil {
		t.Fatalf("unprepared admission: %v", err)
	}
	now := time.UnixMilli(1_800_000_000_000).UTC()
	if _, err := storage.PrepareMasterKeyRetirement(ctx, db, storage.MasterKeyRetirementPrepareRequest{Epoch: 1, OldKeyID: "key-a", ReplacementKeyID: "key-b", MemberIDs: []string{"node-0", "node-1", "node-2"}, PreparedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := admitMasterKeyRuntime(ctx, db, old); err != nil {
		t.Fatalf("prepared admission: %v", err)
	}
	if _, err := storage.FenceMasterKeyRetirement(ctx, db, 1, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := admitMasterKeyRuntime(ctx, db, old); err == nil {
		t.Fatal("old key admitted after fence")
	}
	if err := admitMasterKeyRuntime(ctx, db, replacement); err != nil {
		t.Fatalf("replacement rejected after fence: %v", err)
	}
	for _, node := range []string{"node-0", "node-1", "node-2"} {
		if _, err := storage.AttestMasterKeyRetirement(ctx, db, storage.MasterKeyRetirementAttestationRequest{Epoch: 1, NodeID: node, BootID: node + "-boot", ActiveKeyID: "key-b", AttestationSequence: 1, AttestedAt: now.Add(2 * time.Second), Status: storage.MasterKeyRetirementStatus{}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := storage.ReadyMasterKeyRetirement(ctx, db, 1, now.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := admitMasterKeyRuntime(ctx, db, old); err == nil {
		t.Fatal("old key admitted after ready")
	}
	if err := admitMasterKeyRuntime(ctx, db, replacement); err != nil {
		t.Fatalf("replacement rejected after ready: %v", err)
	}
}

// GA66-RETIRE-001: runtime admission keeps rejecting a retired key once the
// next epoch is prepared or aborted, when the barrier row no longer names it.
func TestMasterKeyRetirementRuntimeAdmissionRejectsRetiredKeyAfterNextEpoch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := retirementCmdDB(t, true)
	old, current := retirementCmdKeyring(t, "key-a"), retirementCmdKeyring(t, "key-b")
	now := time.UnixMilli(1_800_000_000_000).UTC()
	if _, err := storage.PrepareMasterKeyRetirement(ctx, db, storage.MasterKeyRetirementPrepareRequest{Epoch: 1, OldKeyID: "key-a", ReplacementKeyID: "key-b", MemberIDs: []string{"node-0"}, PreparedAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.FenceMasterKeyRetirement(ctx, db, 1, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.AttestMasterKeyRetirement(ctx, db, storage.MasterKeyRetirementAttestationRequest{Epoch: 1, NodeID: "node-0", BootID: "boot-0", ActiveKeyID: "key-b", AttestationSequence: 1, AttestedAt: now.Add(2 * time.Second), Status: storage.MasterKeyRetirementStatus{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.ReadyMasterKeyRetirement(ctx, db, 1, now.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := admitMasterKeyRuntime(ctx, db, current); err != nil {
		t.Fatalf("replacement rejected while its epoch was ready: %v", err)
	}
	if _, err := storage.PrepareMasterKeyRetirement(ctx, db, storage.MasterKeyRetirementPrepareRequest{Epoch: 2, OldKeyID: "key-b", ReplacementKeyID: "key-c", MemberIDs: []string{"node-0"}, PreparedAt: now.Add(4 * time.Second)}); err != nil {
		t.Fatal(err)
	}
	if err := admitMasterKeyRuntime(ctx, db, old); err == nil {
		t.Fatal("retired key admitted while the next epoch was prepared")
	}
	if err := admitMasterKeyRuntime(ctx, db, current); err != nil {
		t.Fatalf("replacement rejected while the next epoch was prepared: %v", err)
	}
	if _, err := storage.AbortMasterKeyRetirement(ctx, db, 2, now.Add(5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := admitMasterKeyRuntime(ctx, db, old); err == nil {
		t.Fatal("retired key admitted after the next epoch was aborted")
	}
	if err := admitMasterKeyRuntime(ctx, db, current); err != nil {
		t.Fatalf("replacement rejected after the next epoch was aborted: %v", err)
	}
}

func TestMasterKeyRetirementWorkerSkipsUnsafeAndAttestsWithMonotonicSequence(t *testing.T) {
	t.Parallel()
	db := retirementCmdDB(t, false)
	keyring := retirementCmdKeyring(t, "key-b")
	barrier := storage.MasterKeyRetirement{Epoch: 7, OldKeyID: "key-a", ReplacementKeyID: "key-b", State: storage.MasterKeyRetirementFenced, FencedAt: time.UnixMilli(1_800_000_000_010).Add(-90*24*time.Hour - time.Second)}
	unsafe := storage.MasterKeyRetirementStatus{OldReferences: 1, PasskeyEnabled: false}
	var inspections int
	var requests []storage.MasterKeyRetirementAttestationRequest
	worker := &masterKeyRetirementWorker{
		db: db, keyring: keyring, issuer: "http://localhost:8080", nodeID: "node-0", bootID: "boot-0",
		now:  func() time.Time { return time.UnixMilli(1_800_000_000_010).UTC() },
		load: func(context.Context, storage.Database) (storage.MasterKeyRetirement, error) { return barrier, nil },
		inspect: func(context.Context, storage.Database, *oidc.Keyring, string, *passkey.Service, string, time.Time) (storage.MasterKeyRetirementStatus, error) {
			inspections++
			if inspections == 1 {
				return unsafe, nil
			}
			return storage.MasterKeyRetirementStatus{}, nil
		},
		attest: func(_ context.Context, _ storage.Database, request storage.MasterKeyRetirementAttestationRequest) (storage.MasterKeyRetirement, error) {
			requests = append(requests, request)
			return barrier, nil
		},
	}
	if err := worker.Step(context.Background()); err != nil || len(requests) != 0 || worker.sequence != 0 {
		t.Fatalf("unsafe step err=%v requests=%d sequence=%d", err, len(requests), worker.sequence)
	}
	if err := worker.Step(context.Background()); err != nil || len(requests) != 1 || requests[0].AttestationSequence != 1 || worker.sequence != 1 {
		t.Fatalf("first safe step err=%v requests=%#v sequence=%d", err, requests, worker.sequence)
	}
	if err := worker.Step(context.Background()); err != nil || len(requests) != 2 || requests[1].AttestationSequence != 2 || worker.sequence != 2 {
		t.Fatalf("second safe step err=%v requests=%#v sequence=%d", err, requests, worker.sequence)
	}
	persisted := barrier
	persisted.Attestations = []storage.MasterKeyRetirementAttestation{{NodeID: "node-0", BootID: "boot-0", ActiveKeyID: "key-b", AttestationSequence: 2, AttestedAt: time.UnixMilli(1_800_000_000_010).UTC(), Status: storage.MasterKeyRetirementStatus{}}}
	var restartRequest storage.MasterKeyRetirementAttestationRequest
	restarted := &masterKeyRetirementWorker{
		db: db, keyring: keyring, issuer: "http://localhost:8080", nodeID: "node-0", bootID: "boot-1",
		now:  func() time.Time { return time.UnixMilli(1_800_000_000_011).UTC() },
		load: func(context.Context, storage.Database) (storage.MasterKeyRetirement, error) { return persisted, nil },
		inspect: func(context.Context, storage.Database, *oidc.Keyring, string, *passkey.Service, string, time.Time) (storage.MasterKeyRetirementStatus, error) {
			return storage.MasterKeyRetirementStatus{}, nil
		},
		attest: func(_ context.Context, _ storage.Database, request storage.MasterKeyRetirementAttestationRequest) (storage.MasterKeyRetirement, error) {
			restartRequest = request
			return persisted, nil
		},
	}
	if err := restarted.Step(context.Background()); err != nil || restartRequest.BootID != "boot-1" || restartRequest.AttestationSequence != 3 || restarted.sequence != 3 {
		t.Fatalf("restart err=%v request=%#v sequence=%d", err, restartRequest, restarted.sequence)
	}
}

func TestInspectMasterKeyRetirementPasskeyDisabledIsExplicitZero(t *testing.T) {
	t.Parallel()
	db := retirementCmdDB(t, true)
	keyring := retirementCmdKeyring(t, "key-b")
	status, err := inspectMasterKeyRetirement(context.Background(), db, keyring, "http://localhost:8080", nil, "key-a", time.UnixMilli(1_800_000_000_000).UTC())
	if err != nil || status.PasskeyEnabled || status.PasskeyReferences != 0 {
		t.Fatalf("status=%#v err=%v", status, err)
	}
}

// GA-STOR-001: with passkeys disabled the passkey families cannot be inspected
// or rewrapped, so retained rows must block retirement instead of reporting
// zero passkey references.
func TestMasterKeyRetirementRejectsRetainedPasskeyRowsWhenDisabled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := retirementCmdDB(t, true)
	keyring := retirementCmdKeyring(t, "key-b")
	now := time.UnixMilli(1_800_000_000_000).UTC()
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "retirement-disabled-passkey-credential", SQL: `INSERT INTO identity_webauthn_credentials (credential_id,subject,name,credential_json,sign_count,user_verified,registered_at_unix_ms,last_used_at_unix_ms) VALUES (?,?,?,?,?,?,?,?)`, Args: []any{"credential-id", "subject", "privacy", "sealed-under-key-a", int64(0), int64(1), now.UnixMilli(), now.UnixMilli()}}); err != nil {
		t.Fatal(err)
	}
	status, err := inspectMasterKeyRetirement(ctx, db, keyring, "http://localhost:8080", nil, "key-a", now)
	if err == nil || status.PasskeyEnabled || status.PasskeyReferences != 0 {
		t.Fatalf("retained passkey rows were not rejected: status=%#v err=%v", status, err)
	}
	if _, err := storage.PrepareMasterKeyRetirement(ctx, db, storage.MasterKeyRetirementPrepareRequest{Epoch: 1, OldKeyID: "key-a", ReplacementKeyID: "key-b", MemberIDs: []string{"node-0"}, PreparedAt: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.FenceMasterKeyRetirement(ctx, db, 1, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	worker, err := newMasterKeyRetirementWorker(db, keyring, "http://localhost:8080", "node-0", "boot-0", nil)
	if err != nil {
		t.Fatal(err)
	}
	worker.now = func() time.Time { return now.Add(90*24*time.Hour + 2*time.Second) }
	if err := worker.Step(ctx); err == nil {
		t.Fatal("worker attested while uninspected passkey rows were retained")
	}
	barrier, err := storage.LoadMasterKeyRetirement(ctx, db)
	if err != nil || barrier.State != storage.MasterKeyRetirementFenced || len(barrier.Attestations) != 0 {
		t.Fatalf("retirement advanced past uninspected passkey rows: %#v err=%v", barrier, err)
	}
	if !keyring.HasKey("key-a") {
		t.Fatal("old key was retired while uninspected passkey rows remained")
	}
}

func TestInspectMasterKeyRetirementIncludesLoginRevoke(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := retirementCmdDB(t, true)
	old, active := retirementCmdKeyring(t, "key-a"), retirementCmdKeyring(t, "key-b")
	subject, generation := "login-revoke-retirement", strings.Repeat("g", 22)
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "login-revoke-retirement-user", SQL: `INSERT INTO identity_users(subject,username,password_phc) VALUES(?,?,?)`, Args: []any{subject, subject, ""}}); err != nil {
		t.Fatal(err)
	}
	envelope, err := old.SealEnvelope(oidc.LoginRevokeCodePurpose(subject, generation), []byte(strings.Repeat("A", 48)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "login-revoke-retirement-row", SQL: `INSERT INTO identity_login_revoke(subject,generation,code_envelope) VALUES(?,?,?)`, Args: []any{subject, generation, envelope}}); err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(1_800_000_000_000).UTC()
	status, err := inspectMasterKeyRetirement(ctx, db, active, "http://localhost:8080", nil, "key-a", now)
	if err != nil || status.OldReferences != 1 || status.NonActiveReferences != 0 {
		t.Fatalf("old login-revoke retirement=%#v err=%v", status, err)
	}
	if result, err := oidc.RewrapLoginRevokeCodeBatch(ctx, db, active, ""); err != nil || result.Rewrapped != 1 {
		t.Fatalf("login-revoke rewrap=%#v err=%v", result, err)
	}
	status, err = inspectMasterKeyRetirement(ctx, db, active, "http://localhost:8080", nil, "key-a", now)
	if err != nil || status.OldReferences != 0 || status.NonActiveReferences != 0 || status.TamperReferences != 0 {
		t.Fatalf("rewrapped login-revoke retirement=%#v err=%v", status, err)
	}
}

func TestInspectMasterKeyRetirementIncludesEmailOutbox(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := retirementCmdDB(t, true)
	old, active := retirementCmdKeyring(t, "key-a"), retirementCmdKeyring(t, "key-b")
	writer, err := recovery.NewEmailOutbox(db, func(context.Context, string, string, string, string) error { return nil }, recovery.WithEnvelopeKeyring(old))
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Enqueue(ctx, "user@example.test", "password reset", "Reset", "<p>html</p>", "text body"); err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(1_800_000_000_000).UTC()
	status, err := inspectMasterKeyRetirement(ctx, db, active, "http://localhost:8080", nil, "key-a", now)
	if err != nil || status.OldReferences != 2 || status.NonActiveReferences != 0 {
		t.Fatalf("old email outbox retirement=%#v err=%v", status, err)
	}

	worker, err := newMasterKeyRewrapWorker(db, active, "http://localhost:8080")
	if err != nil {
		t.Fatal(err)
	}
	if worker.rewrapEmailOutbox == nil {
		t.Fatal("email outbox rewrap is not registered in the master-key rewrap worker")
	}
	result, err := worker.rewrapEmailOutbox(ctx, "")
	if err != nil || result.Rewrapped != 2 || !result.Done {
		t.Fatalf("email outbox rewrap=%#v err=%v", result, err)
	}
	status, err = inspectMasterKeyRetirement(ctx, db, active, "http://localhost:8080", nil, "key-a", now)
	if err != nil || status.OldReferences != 0 || status.NonActiveReferences != 0 || status.TamperReferences != 0 {
		t.Fatalf("rewrapped email outbox retirement=%#v status=%#v err=%v", result, status, err)
	}
}

func TestMasterKeyRetirementWorkerRunUsesInjectedTriggerAndCancellation(t *testing.T) {
	t.Parallel()
	db := retirementCmdDB(t, false)
	keyring := retirementCmdKeyring(t, "key-b")
	ticks := make(chan time.Time)
	called := make(chan struct{}, 1)
	worker := &masterKeyRetirementWorker{
		db: db, keyring: keyring, nodeID: "node-0", bootID: "boot-0", now: time.Now,
		load: func(context.Context, storage.Database) (storage.MasterKeyRetirement, error) {
			called <- struct{}{}
			return storage.MasterKeyRetirement{}, storage.ErrMasterKeyRetirementNotPrepared
		},
		inspect: func(context.Context, storage.Database, *oidc.Keyring, string, *passkey.Service, string, time.Time) (storage.MasterKeyRetirementStatus, error) {
			return storage.MasterKeyRetirementStatus{}, nil
		},
		attest: func(context.Context, storage.Database, storage.MasterKeyRetirementAttestationRequest) (storage.MasterKeyRetirement, error) {
			return storage.MasterKeyRetirement{}, nil
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- worker.run(ctx, ticks) }()
	ticks <- time.Time{}
	select {
	case <-called:
	case <-time.After(time.Second):
		t.Fatal("injected trigger did not run worker")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("worker run=%v", err)
	}
}

func TestMasterKeyRetirementWaitsForPasswordlessCookieLifetime(t *testing.T) {
	for _, test := range []struct {
		name          string
		ttl           time.Duration
		wait          time.Duration
		passkeyActive bool
	}{
		{name: "application-default", wait: 90 * 24 * time.Hour, passkeyActive: true},
		{name: "configured-lifetime", ttl: 120 * 24 * time.Hour, wait: 120 * 24 * time.Hour, passkeyActive: true},
		{name: "existing-overlap-without-passkeys", wait: 90 * 24 * time.Hour},
	} {
		t.Run(test.name, func(t *testing.T) {
			db := retirementCmdDB(t, false)
			newKeyring := retirementCmdKeyring(t, "key-b")
			var service *passkey.Service
			if test.passkeyActive {
				config := passkey.Config{
					RPID: "example.test", RPDisplayName: "Example", Origins: []string{"https://example.test"},
					CookieKey: []byte(strings.Repeat("k", 32)), RenewTTL: test.ttl, Keyring: newKeyring,
				}
				var err error
				service, err = passkey.New(db, config)
				if err != nil {
					t.Fatal(err)
				}
			}
			preparedAt := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
			fencedAt := preparedAt.Add(180 * 24 * time.Hour)
			currentTime := fencedAt
			barrier := storage.MasterKeyRetirement{Epoch: 1, OldKeyID: "key-a", ReplacementKeyID: "key-b", State: storage.MasterKeyRetirementFenced, PreparedAt: preparedAt, FencedAt: fencedAt}
			attested := 0
			worker := &masterKeyRetirementWorker{
				db: db, keyring: newKeyring, passkey: service, nodeID: "node-0", bootID: "boot-0",
				now:  func() time.Time { return currentTime },
				load: func(context.Context, storage.Database) (storage.MasterKeyRetirement, error) { return barrier, nil },
				inspect: func(context.Context, storage.Database, *oidc.Keyring, string, *passkey.Service, string, time.Time) (storage.MasterKeyRetirementStatus, error) {
					return storage.MasterKeyRetirementStatus{}, nil
				},
				attest: func(_ context.Context, _ storage.Database, request storage.MasterKeyRetirementAttestationRequest) (storage.MasterKeyRetirement, error) {
					attested++
					return barrier, nil
				},
			}

			currentTime = fencedAt.Add(test.wait - time.Second)
			if err := worker.Step(context.Background()); err != nil {
				t.Fatal(err)
			}
			if attested != 0 {
				t.Fatalf("worker attested %d seconds before passwordless cookie expiry", attested)
			}

			currentTime = fencedAt.Add(test.wait)
			if err := worker.Step(context.Background()); err != nil {
				t.Fatal(err)
			}
			if attested != 1 {
				t.Fatalf("worker attested %d times at passwordless cookie expiry, want 1", attested)
			}
		})
	}
}

func TestMasterKeyRetirementWorkerRunReportsInjectedError(t *testing.T) {
	t.Parallel()
	db := retirementCmdDB(t, false)
	keyring := retirementCmdKeyring(t, "key-b")
	want := errors.New("barrier unavailable")
	reported := make(chan error, 1)
	worker := &masterKeyRetirementWorker{
		db: db, keyring: keyring, nodeID: "node-0", bootID: "boot-0", now: time.Now,
		load: func(context.Context, storage.Database) (storage.MasterKeyRetirement, error) {
			return storage.MasterKeyRetirement{}, want
		},
		inspect: func(context.Context, storage.Database, *oidc.Keyring, string, *passkey.Service, string, time.Time) (storage.MasterKeyRetirementStatus, error) {
			return storage.MasterKeyRetirementStatus{}, nil
		},
		attest: func(context.Context, storage.Database, storage.MasterKeyRetirementAttestationRequest) (storage.MasterKeyRetirement, error) {
			return storage.MasterKeyRetirement{}, nil
		},
		onError: func(err error) { reported <- err },
	}
	ctx, cancel := context.WithCancel(context.Background())
	ticks := make(chan time.Time)
	done := make(chan error, 1)
	go func() { done <- worker.run(ctx, ticks) }()
	ticks <- time.Time{}
	if err := <-reported; !errors.Is(err, want) {
		t.Fatalf("reported=%v want=%v", err, want)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("worker run=%v", err)
	}
}

// The worker must never delete a retired key: the housekeeping cleanup owner
// is the only path, and it waits out the overlap period and requires an
// acknowledged archival receipt (GA-STOR-002).
func TestMasterKeyRetirementWorkerLeavesRetiredKeyToCleanupOwner(t *testing.T) {
	t.Parallel()
	db := retirementCmdDB(t, false)
	keyring := retirementCmdKeyring(t, "key-b")
	barrier := storage.MasterKeyRetirement{Epoch: 3, OldKeyID: "key-a", ReplacementKeyID: "key-b", State: storage.MasterKeyRetirementReady}
	worker := &masterKeyRetirementWorker{
		db: db, keyring: keyring, issuer: "http://localhost:8080", nodeID: "node-0", bootID: "boot-0",
		now:  func() time.Time { return time.UnixMilli(1_800_000_000_010).UTC() },
		load: func(context.Context, storage.Database) (storage.MasterKeyRetirement, error) { return barrier, nil },
		inspect: func(context.Context, storage.Database, *oidc.Keyring, string, *passkey.Service, string, time.Time) (storage.MasterKeyRetirementStatus, error) {
			return storage.MasterKeyRetirementStatus{}, nil
		},
		attest: func(_ context.Context, _ storage.Database, request storage.MasterKeyRetirementAttestationRequest) (storage.MasterKeyRetirement, error) {
			return barrier, nil
		},
	}
	if !keyring.HasKey("key-a") {
		t.Fatal("key-a not in keyring before step")
	}
	if err := worker.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !keyring.HasKey("key-a") {
		t.Fatal("worker deleted the retired key outside the acknowledged-archival cleanup owner")
	}
}

func retirementCmdDB(t *testing.T, migrate bool) *rhiza.DB {
	t.Helper()
	db, err := rhiza.Open(context.Background(), rhiza.Config{NodeID: "cmd-retirement-test", DataDir: migratedDataDir(t, "cmd-retirement-test")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if migrate {
		if err := storage.Migrate(context.Background(), db); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func retirementCmdKeyring(t *testing.T, active string) *oidc.Keyring {
	t.Helper()
	dir := t.TempDir()
	for _, id := range []string{"key-a", "key-b", "key-c"} {
		path := filepath.Join(dir, id)
		value := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(id[len(id)-1])}, 32))
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keyring, err := oidc.LoadKeyring(dir, active)
	if err != nil {
		t.Fatal(err)
	}
	return keyring
}

func testDynamicRetirementNodeID(podUID string) string {
	sum := sha256.Sum256([]byte("rhiza-managed-node-v1\x00" + podUID))
	return "rhiza-n-" + hex.EncodeToString(sum[:])
}

func TestDynamicMasterKeyRetirementWorkerAttestsAndAdmitsManagedCluster(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := retirementCmdDB(t, true)
	oldKeyring := retirementCmdKeyring(t, "key-a")
	replacementKeyring := retirementCmdKeyring(t, "key-b")
	now := time.UnixMilli(1_800_000_000_000).UTC()

	n0 := testDynamicRetirementNodeID("pod-0")
	n1 := testDynamicRetirementNodeID("pod-1")
	n2 := testDynamicRetirementNodeID("pod-2")
	n3 := testDynamicRetirementNodeID("pod-3")
	members := []string{n0, n1, n2, n3}

	snap := storage.MembershipSnapshot{Managed: true, LocalNodeID: n2, MemberIDs: members}
	if _, err := storage.PrepareMasterKeyRetirementWithMembership(ctx, db, storage.MasterKeyRetirementPrepareRequest{
		Epoch: 1, OldKeyID: "key-a", ReplacementKeyID: "key-b", PreparedAt: now,
	}, snap); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.FenceMasterKeyRetirementWithMembership(ctx, db, 1, now.Add(time.Second), snap); err != nil {
		t.Fatal(err)
	}
	if err := admitMasterKeyRuntime(ctx, db, oldKeyring); err == nil {
		t.Fatal("old key admitted for 4-node fenced barrier")
	}
	if err := admitMasterKeyRuntime(ctx, db, replacementKeyring); err != nil {
		t.Fatalf("replacement key rejected for 4-node fenced barrier: %v", err)
	}

	provider := storage.MembershipProviderFunc(func(context.Context) (storage.MembershipSnapshot, error) {
		return snap, nil
	})
	worker, err := newDynamicMasterKeyRetirementWorker(db, replacementKeyring, "http://localhost:8080", provider, "boot-n2", nil)
	if err != nil {
		t.Fatal(err)
	}
	worker.now = func() time.Time { return now.Add(90*24*time.Hour + 2*time.Second) }
	if err := worker.Step(ctx); err != nil {
		t.Fatalf("dynamic worker step: %v", err)
	}
	barrier, err := storage.LoadMasterKeyRetirement(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if len(barrier.Attestations) != 1 || barrier.Attestations[0].NodeID != n2 || barrier.Attestations[0].BootID != "boot-n2" {
		t.Fatalf("attestations=%#v", barrier.Attestations)
	}
}

func TestDynamicMasterKeyRetirementWorkerFailsClosedOnTransitionDriftAndOutsideMember(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := retirementCmdDB(t, false)
	keyring := retirementCmdKeyring(t, "key-b")
	n0 := testDynamicRetirementNodeID("pod-0")
	n1 := testDynamicRetirementNodeID("pod-1")
	n2 := testDynamicRetirementNodeID("pod-2")
	n3 := testDynamicRetirementNodeID("pod-3")
	outsider := testDynamicRetirementNodeID("pod-outsider")

	fencedAt := time.UnixMilli(1_800_000_000_010).Add(-90*24*time.Hour - time.Second).UTC()
	pinnedSnap := storage.MembershipSnapshot{Managed: true, LocalNodeID: n0, MemberIDs: []string{n0, n1, n2}}
	pinnedDigest, err := pinnedSnap.TopologyDigest()
	if err != nil {
		t.Fatal(err)
	}
	barrier := storage.MasterKeyRetirement{
		Epoch:            5,
		OldKeyID:         "key-a",
		ReplacementKeyID: "key-b",
		Membership:       []string{n0, n1, n2},
		MembershipDigest: pinnedDigest,
		State:            storage.MasterKeyRetirementFenced,
		FencedAt:         fencedAt,
	}

	var mu sync.Mutex
	var current storage.MembershipSnapshot
	var providerErr error
	var inspected, attested int
	worker, err := newDynamicMasterKeyRetirementWorker(db, keyring, "http://localhost:8080", storage.MembershipProviderFunc(func(context.Context) (storage.MembershipSnapshot, error) {
		mu.Lock()
		defer mu.Unlock()
		if providerErr != nil {
			return storage.MembershipSnapshot{}, providerErr
		}
		return current, nil
	}), "boot-0", nil)
	if err != nil {
		t.Fatal(err)
	}
	worker.now = func() time.Time { return time.UnixMilli(1_800_000_000_010).UTC() }
	worker.load = func(context.Context, storage.Database) (storage.MasterKeyRetirement, error) { return barrier, nil }
	worker.inspect = func(context.Context, storage.Database, *oidc.Keyring, string, *passkey.Service, string, time.Time) (storage.MasterKeyRetirementStatus, error) {
		inspected++
		return storage.MasterKeyRetirementStatus{}, nil
	}
	worker.attestWithMembership = func(context.Context, storage.Database, storage.MasterKeyRetirementAttestationRequest, storage.MembershipSnapshot) (storage.MasterKeyRetirement, error) {
		attested++
		return barrier, nil
	}

	for _, tc := range []struct {
		name string
		snap storage.MembershipSnapshot
		err  error
	}{
		{name: "transition active", snap: storage.MembershipSnapshot{Managed: true, LocalNodeID: n0, MemberIDs: []string{n0, n1, n2, n3}, TransitionActive: true}},
		{name: "local not in snapshot", snap: storage.MembershipSnapshot{Managed: true, LocalNodeID: outsider, MemberIDs: []string{n0, n1, n2}}},
		{name: "drifted digest", snap: storage.MembershipSnapshot{Managed: true, LocalNodeID: n1, MemberIDs: []string{n1, n2, n3}}},
		{name: "local not in barrier", snap: storage.MembershipSnapshot{Managed: true, LocalNodeID: n3, MemberIDs: []string{n0, n1, n2, n3}}},
		{name: "provider error", err: errors.New("admission unavailable")},
	} {
		mu.Lock()
		current = tc.snap
		providerErr = tc.err
		mu.Unlock()
		if err := worker.Step(ctx); err == nil {
			t.Fatalf("%s: expected fail-closed error, got nil", tc.name)
		}
	}
	if inspected != 0 || attested != 0 {
		t.Fatalf("fail-closed cases ran inspect=%d attest=%d", inspected, attested)
	}
}

func TestMasterKeyRetirementWorkerRejectsSupersededBootID(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := retirementCmdDB(t, false)
	keyring := retirementCmdKeyring(t, "key-b")
	fencedAt := time.UnixMilli(1_800_000_000_010).Add(-90*24*time.Hour - time.Second).UTC()
	barrier := storage.MasterKeyRetirement{
		Epoch:            7,
		OldKeyID:         "key-a",
		ReplacementKeyID: "key-b",
		Membership:       []string{"node-0"},
		State:            storage.MasterKeyRetirementFenced,
		FencedAt:         fencedAt,
	}

	var attested int
	worker := &masterKeyRetirementWorker{
		db: db, keyring: keyring, issuer: "http://localhost:8080", nodeID: "node-0", bootID: "boot-0",
		now:  func() time.Time { return time.UnixMilli(1_800_000_000_010).UTC() },
		load: func(context.Context, storage.Database) (storage.MasterKeyRetirement, error) { return barrier, nil },
		inspect: func(context.Context, storage.Database, *oidc.Keyring, string, *passkey.Service, string, time.Time) (storage.MasterKeyRetirementStatus, error) {
			return storage.MasterKeyRetirementStatus{}, nil
		},
		attest: func(_ context.Context, _ storage.Database, req storage.MasterKeyRetirementAttestationRequest) (storage.MasterKeyRetirement, error) {
			attested++
			return barrier, nil
		},
	}
	if err := worker.Step(ctx); err != nil || attested != 1 {
		t.Fatalf("initial step err=%v attested=%d", err, attested)
	}

	// Simulate a restarted process ("boot-1") advancing attestation sequence to 2.
	barrier.Attestations = []storage.MasterKeyRetirementAttestation{
		{NodeID: "node-0", BootID: "boot-1", ActiveKeyID: "key-b", AttestationSequence: 2, AttestedAt: time.UnixMilli(1_800_000_000_010).UTC()},
	}
	if err := worker.Step(ctx); err == nil {
		t.Fatal("superseded boot-0 worker attested after boot-1 took over")
	}
	if attested != 1 {
		t.Fatalf("superseded worker called attest (%d times)", attested)
	}

	// A fresh worker ("boot-2") that has not attempted this epoch can take over cleanly.
	fresh := &masterKeyRetirementWorker{
		db: db, keyring: keyring, issuer: "http://localhost:8080", nodeID: "node-0", bootID: "boot-2",
		now:  func() time.Time { return time.UnixMilli(1_800_000_000_011).UTC() },
		load: func(context.Context, storage.Database) (storage.MasterKeyRetirement, error) { return barrier, nil },
		inspect: func(context.Context, storage.Database, *oidc.Keyring, string, *passkey.Service, string, time.Time) (storage.MasterKeyRetirementStatus, error) {
			return storage.MasterKeyRetirementStatus{}, nil
		},
		attest: func(_ context.Context, _ storage.Database, req storage.MasterKeyRetirementAttestationRequest) (storage.MasterKeyRetirement, error) {
			if req.BootID != "boot-2" || req.AttestationSequence != 3 {
				t.Fatalf("unexpected fresh takeover req=%#v", req)
			}
			attested++
			return barrier, nil
		},
	}
	if err := fresh.Step(ctx); err != nil || attested != 2 {
		t.Fatalf("fresh takeover err=%v attested=%d", err, attested)
	}

	t.Run("dynamic_worker_and_post_commit_unknown", func(t *testing.T) {
		n0 := testDynamicRetirementNodeID("pod-0")
		n1 := testDynamicRetirementNodeID("pod-1")
		n2 := testDynamicRetirementNodeID("pod-2")
		snap := storage.MembershipSnapshot{Managed: true, LocalNodeID: n0, MemberIDs: []string{n0, n1, n2}}
		digest, err := snap.TopologyDigest()
		if err != nil {
			t.Fatal(err)
		}
		dynBarrier := storage.MasterKeyRetirement{
			Epoch:            8,
			OldKeyID:         "key-a",
			ReplacementKeyID: "key-b",
			Membership:       []string{n0, n1, n2},
			MembershipDigest: digest,
			State:            storage.MasterKeyRetirementFenced,
			FencedAt:         fencedAt,
		}
		provider := storage.MembershipProviderFunc(func(context.Context) (storage.MembershipSnapshot, error) {
			return snap, nil
		})
		dynWorker, err := newDynamicMasterKeyRetirementWorker(db, keyring, "http://localhost:8080", provider, "boot-a", nil)
		if err != nil {
			t.Fatal(err)
		}
		dynWorker.now = func() time.Time { return time.UnixMilli(1_800_000_000_010).UTC() }
		dynWorker.load = func(context.Context, storage.Database) (storage.MasterKeyRetirement, error) {
			return dynBarrier, nil
		}
		dynWorker.inspect = func(context.Context, storage.Database, *oidc.Keyring, string, *passkey.Service, string, time.Time) (storage.MasterKeyRetirementStatus, error) {
			return storage.MasterKeyRetirementStatus{}, nil
		}
		var dynCalls int
		dynWorker.attestWithMembership = func(_ context.Context, _ storage.Database, req storage.MasterKeyRetirementAttestationRequest, _ storage.MembershipSnapshot) (storage.MasterKeyRetirement, error) {
			dynCalls++
			if dynCalls == 1 {
				return storage.MasterKeyRetirement{}, rhiza.ErrCommitUnknown
			}
			return dynBarrier, nil
		}
		if err := dynWorker.Step(ctx); !errors.Is(err, rhiza.ErrCommitUnknown) || dynCalls != 1 {
			t.Fatalf("first step after ErrCommitUnknown=%v calls=%d", err, dynCalls)
		}
		// Replacement boot-b attests seq=1 after boot-a's ambiguous commit outcome.
		dynBarrier.Attestations = []storage.MasterKeyRetirementAttestation{
			{NodeID: n0, BootID: "boot-b", ActiveKeyID: "key-b", AttestationSequence: 1, AttestedAt: time.UnixMilli(1_800_000_000_010).UTC()},
		}
		if err := dynWorker.Step(ctx); err == nil || !strings.Contains(err.Error(), "superseded") {
			t.Fatalf("superseded dynamic worker after ErrCommitUnknown err=%v", err)
		}
		if dynCalls != 1 {
			t.Fatalf("superseded dynamic worker called attestWithMembership %d times, want 1", dynCalls)
		}
	})
}

func TestDynamicMasterKeyRetirementWorkerZombieAfterSupersededAcrossEpoch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := retirementCmdDB(t, true)
	keyring := retirementCmdKeyring(t, "key-b")
	now := time.UnixMilli(1_800_000_000_000).UTC()
	stepNow := now.Add(90*24*time.Hour + 10*time.Second)

	n0 := testDynamicRetirementNodeID("pod-0")
	n1 := testDynamicRetirementNodeID("pod-1")
	n2 := testDynamicRetirementNodeID("pod-2")
	snap := storage.MembershipSnapshot{Managed: true, LocalNodeID: n0, MemberIDs: []string{n0, n1, n2}}
	provider := storage.MembershipProviderFunc(func(context.Context) (storage.MembershipSnapshot, error) {
		return snap, nil
	})

	if _, err := storage.PrepareMasterKeyRetirementWithMembership(ctx, db, storage.MasterKeyRetirementPrepareRequest{
		Epoch: 1, OldKeyID: "key-a", ReplacementKeyID: "key-b", PreparedAt: now,
	}, snap); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.FenceMasterKeyRetirementWithMembership(ctx, db, 1, now.Add(time.Second), snap); err != nil {
		t.Fatal(err)
	}

	workerA, err := newDynamicMasterKeyRetirementWorker(db, keyring, "http://localhost:8080", provider, "boot-A", nil)
	if err != nil {
		t.Fatal(err)
	}
	workerA.now = func() time.Time { return stepNow }

	workerB, err := newDynamicMasterKeyRetirementWorker(db, keyring, "http://localhost:8080", provider, "boot-B", nil)
	if err != nil {
		t.Fatal(err)
	}
	workerB.now = func() time.Time { return stepNow.Add(time.Second) }

	// Also test a third worker (workerC) that attests Epoch 1 twice (seq=2)
	// and never observes supersession in Epoch 1 before Epoch 1 aborts.
	workerC, err := newDynamicMasterKeyRetirementWorker(db, keyring, "http://localhost:8080", provider, "boot-C", nil)
	if err != nil {
		t.Fatal(err)
	}
	workerC.now = func() time.Time { return stepNow }

	// Epoch 1: workerC attests twice (seq=1, seq=2) and never observes supersession in Epoch 1;
	// then workerA attests (seq=3), workerB supersedes it (seq=4), and workerA observes supersession.
	if err := workerC.Step(ctx); err != nil {
		t.Fatalf("epoch 1 workerC step 1: %v", err)
	}
	if err := workerC.Step(ctx); err != nil {
		t.Fatalf("epoch 1 workerC step 2: %v", err)
	}
	if err := workerA.Step(ctx); err != nil {
		t.Fatalf("epoch 1 workerA step: %v", err)
	}
	if err := workerB.Step(ctx); err != nil {
		t.Fatalf("epoch 1 workerB step: %v", err)
	}
	if err := workerA.Step(ctx); err == nil || !strings.Contains(err.Error(), "superseded") {
		t.Fatalf("epoch 1 workerA supersession err=%v", err)
	}

	// Abort Epoch 1 and prepare + fence Epoch 2.
	if _, err := storage.AbortMasterKeyRetirementWithMembership(ctx, db, 1, now.Add(2*time.Second), snap); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.PrepareMasterKeyRetirementWithMembership(ctx, db, storage.MasterKeyRetirementPrepareRequest{
		Epoch: 2, OldKeyID: "key-a", ReplacementKeyID: "key-b", PreparedAt: now.Add(3 * time.Second),
	}, snap); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.FenceMasterKeyRetirementWithMembership(ctx, db, 2, now.Add(4*time.Second), snap); err != nil {
		t.Fatal(err)
	}

	// Sticky supersession: even before workerB attests in Epoch 2, workerA must fail closed.
	if err := workerA.Step(ctx); err == nil || !strings.Contains(err.Error(), "superseded") {
		t.Fatalf("epoch 2 pre-attestation zombie workerA err=%v", err)
	}
	barrier, err := storage.LoadMasterKeyRetirement(ctx, db)
	if err != nil || len(barrier.Attestations) != 0 {
		t.Fatalf("epoch 2 barrier before workerB=%#v err=%v", barrier, err)
	}

	// workerB attests in Epoch 2 (seq=1).
	if err := workerB.Step(ctx); err != nil {
		t.Fatalf("epoch 2 workerB step: %v", err)
	}
	// workerA must still fail closed and never overwrite boot-B.
	if err := workerA.Step(ctx); err == nil || !strings.Contains(err.Error(), "superseded") {
		t.Fatalf("epoch 2 post-attestation zombie workerA err=%v", err)
	}
	// workerC (which had sequence=2 from prior epoch without having observed supersession)
	// must also detect boot-B != boot-C in Epoch 2 (even though boot-B's seq=1 < 2).
	if err := workerC.Step(ctx); err == nil || !strings.Contains(err.Error(), "superseded") {
		t.Fatalf("epoch 2 unobserved cross-epoch zombie workerC err=%v", err)
	}

	barrier, err = storage.LoadMasterKeyRetirement(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if len(barrier.Attestations) != 1 || barrier.Attestations[0].BootID != "boot-B" {
		t.Fatalf("epoch 2 attestations=%#v, want only boot-B", barrier.Attestations)
	}
}
