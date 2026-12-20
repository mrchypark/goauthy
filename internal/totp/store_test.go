package totp

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func openTestStore(t *testing.T) (*Store, *time.Time) {
	t.Helper()
	root := t.TempDir()
	cfg := rhiza.Config{
		ClusterID: "totp-test",
		NodeID:    "node",
		DataDir:   filepath.Join(root, "data"),
	}
	ctx := context.Background()
	db, err := rhiza.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := storage.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	keyDir := filepath.Join(root, "keys")
	if err := os.MkdirAll(keyDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "k1"), []byte(base64.RawURLEncoding.EncodeToString(make([]byte, 32))), 0600); err != nil {
		t.Fatal(err)
	}
	keyring, err := oidc.LoadKeyring(keyDir, "k1")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_015, 0).UTC()
	store := NewStore(db, keyring)
	store.now = func() time.Time { return now }
	return store, &now
}

func TestStoreAdminAndTableIsolationAndReplay(t *testing.T) {
	ctx := context.Background()
	store, now := openTestStore(t)

	// Enroll admin user and table user with the same user ID ("u1") to verify strict scope isolation.
	adminEnroll, err := store.StartEnrollment(ctx, AdminScope, "u1", "GoAuthy", "admin@example.test")
	if err != nil {
		t.Fatal(err)
	}
	tableA := TableScope("svc_alpha")
	tableB := TableScope("svc_beta")
	tableEnroll, err := store.StartEnrollment(ctx, tableA, "u1", "GoAuthy", "alice@alpha.test")
	if err != nil {
		t.Fatal(err)
	}
	if adminEnroll.SecretBase32 == tableEnroll.SecretBase32 {
		t.Fatal("admin and table secrets must be distinct")
	}

	// Table B must not see Table A's pending enrollment.
	stB, err := store.Status(ctx, tableB, "u1")
	if err != nil || stB.Enrolled || stB.Pending {
		t.Fatalf("tableB should be empty: %+v err=%v", stB, err)
	}

	// Confirm enrollment for Table A.
	secretA, err := DecodeSecretBase32(tableEnroll.SecretBase32)
	if err != nil {
		t.Fatal(err)
	}
	code0, _, err := CodeAt(secretA, *now)
	if err != nil {
		t.Fatal(err)
	}
	// Wrong code fails closed.
	if _, err := store.ConfirmEnrollment(ctx, tableA, "u1", "000000"); !errors.Is(err, ErrInvalidCodeOrReplay) {
		t.Fatalf("expected ErrInvalidCodeOrReplay on bad code, got %v", err)
	}
	if _, err := store.ConfirmEnrollment(ctx, tableA, "u1", code0); err != nil {
		t.Fatalf("confirm failed: %v", err)
	}

	// Re-enrolling an already enabled credential must fail closed.
	if _, err := store.StartEnrollment(ctx, tableA, "u1", "GoAuthy", "alice@alpha.test"); !errors.Is(err, ErrAlreadyEnabled) {
		t.Fatalf("expected ErrAlreadyEnabled, got %v", err)
	}

	// Immediate replay of the enrollment confirmation code must be rejected.
	if _, err := store.VerifyCode(ctx, tableA, "u1", code0); !errors.Is(err, ErrInvalidCodeOrReplay) {
		t.Fatalf("expected replay rejection for confirmation code, got %v", err)
	}

	// Advance clock by one step and verify concurrent double-submit accepts exactly one caller.
	*now = now.Add(30 * time.Second)
	code1, _, err := CodeAt(secretA, *now)
	if err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := store.VerifyCode(ctx, tableA, "u1", code1); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected exactly 1 winner under concurrent TOTP verify, got %d", wins.Load())
	}

	// Cross-table verify using Table A's code against Table B or Admin must fail.
	if _, err := store.VerifyCode(ctx, tableB, "u1", code1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on tableB, got %v", err)
	}
	if _, err := store.VerifyCode(ctx, AdminScope, "u1", code1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound on unconfirmed admin, got %v", err)
	}

	// Disable Table A credential.
	removed, err := store.Disable(ctx, tableA, "u1")
	if err != nil || !removed {
		t.Fatalf("disable failed: removed=%v err=%v", removed, err)
	}
	stA, err := store.Status(ctx, tableA, "u1")
	if err != nil || stA.Enrolled || stA.Pending {
		t.Fatalf("tableA should be empty after disable: %+v err=%v", stA, err)
	}
}
