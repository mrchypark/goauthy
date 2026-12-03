package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestManagedStartRejectsIncompleteBootstrapBeforeStorage(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	backend, err := openAppStorageWithEnv(t.Context(), rhiza.Config{NodeID: "test", DataDir: dataDir}, true, func(string) string { return "" })
	if backend != nil || err == nil || !strings.Contains(err.Error(), "managed execution identity required") {
		t.Fatalf("backend=%v err=%v", backend, err)
	}
	if _, err := os.Stat(dataDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("managed rejection touched data directory: %v", err)
	}

	env := map[string]string{
		"RHIZA_CLUSTER_NAME": "cluster",
		"POD_NAMESPACE":      "ns",
		"RHIZA_CLUSTER_UID":  "cluster-uid",
		"POD_NAME":           "pod-0",
		"POD_UID":            "pod-uid-0",
	}
	backend, err = openAppStorageWithEnv(t.Context(), rhiza.Config{NodeID: "test", DataDir: dataDir}, true, func(k string) string { return env[k] })
	if backend != nil || err == nil || !strings.Contains(err.Error(), "managed profile unavailable") {
		t.Fatalf("missing profile backend=%v err=%v", backend, err)
	}
	if _, err := os.Stat(dataDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("managed profile rejection touched data directory: %v", err)
	}
}

func TestWaitForManagedHostReadyPreservesTimeoutErrorClass(t *testing.T) {
	err := waitForManagedHostReady(t.Context(), 50*time.Millisecond, func(context.Context) error {
		return rhiza.ErrNotReady
	})
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err=%v, want DeadlineExceeded", err)
	}
	if got := startupErrorClass(err); got != "deadline" {
		t.Fatalf("startupErrorClass=%q, want deadline", got)
	}
	if err := waitForManagedHostReady(t.Context(), time.Second, func(context.Context) error {
		return nil
	}); err != nil {
		t.Fatalf("ready wait failed: %v", err)
	}
}

func TestEmbeddedStorageLifecycleAndReadiness(t *testing.T) {
	backend, err := openAppStorage(t.Context(), rhiza.Config{NodeID: "app-runtime-test", DataDir: t.TempDir()}, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := backend.close(); err != nil {
			t.Error(err)
		}
	})
	if err := backend.waitReady(t.Context(), 15*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := backend.ready(t.Context()); err == nil {
		t.Fatal("empty database reported ready")
	}
	if err := storage.Migrate(t.Context(), backend.db); err != nil {
		t.Fatal(err)
	}
	if err := backend.ready(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestStorageCloseHonorsDrainAndPreservesErrors(t *testing.T) {
	closeErr, initialErr := errors.New("close"), errors.New("startup")
	calls := 0
	backend := &appStorage{close: func() error { calls++; return closeErr }}
	if got := closeAppStorage(backend, false, initialErr); !errors.Is(got, initialErr) || calls != 0 {
		t.Fatalf("blocked close: calls=%d err=%v", calls, got)
	}
	if got := closeAppStorage(backend, true, initialErr); !errors.Is(got, initialErr) || !errors.Is(got, closeErr) || calls != 1 {
		t.Fatalf("close: calls=%d err=%v", calls, got)
	}
}

type fakeManagedStartupDB struct {
	mu             sync.Mutex
	migrated       bool
	leaseValue     []byte
	leaseExpires   time.Time
	casCalls       int
	lastLeaseTTLMS int64
	localQueries   int
	linQueries     int
	queryFn        func(context.Context, rhiza.QueryRequest) (rhiza.QueryResponse, error)
	casFn          func(context.Context, rhiza.KVMutationRequest) (rhiza.KVMutationResponse, error)
}

func (f *fakeManagedStartupDB) Execute(_ context.Context, _ rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	return rhiza.ExecuteResponse{MutationReceipt: rhiza.MutationReceipt{Status: rhiza.MutationCommitted, Slot: 1}}, nil
}

func (f *fakeManagedStartupDB) ResolveExecute(_ context.Context, _ rhiza.ExecuteRequest) (rhiza.ResolveExecuteResult, error) {
	return rhiza.ResolveExecuteResult{State: rhiza.ResolveExecuteUnknownOrExpired}, nil
}

func (f *fakeManagedStartupDB) Query(ctx context.Context, req rhiza.QueryRequest) (rhiza.QueryResponse, error) {
	f.mu.Lock()
	if req.Consistency == rhiza.ConsistencyLocal {
		f.localQueries++
	} else {
		f.linQueries++
	}
	queryFn := f.queryFn
	migrated := f.migrated
	f.mu.Unlock()
	if queryFn != nil {
		return queryFn(ctx, req)
	}
	if migrated {
		return rhiza.QueryResponse{Rows: [][]any{{int64(1)}}}, nil
	}
	return rhiza.QueryResponse{}, nil
}

func (f *fakeManagedStartupDB) KVGet(_ context.Context, _ rhiza.KVGetRequest) (rhiza.KVGetResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.leaseValue) == 0 || (!f.leaseExpires.IsZero() && time.Now().After(f.leaseExpires)) {
		f.leaseValue = nil
		return rhiza.KVGetResponse{Found: false}, nil
	}
	return rhiza.KVGetResponse{Found: true, Value: append([]byte(nil), f.leaseValue...)}, nil
}

func (f *fakeManagedStartupDB) KVCAS(ctx context.Context, req rhiza.KVMutationRequest) (rhiza.KVMutationResponse, error) {
	f.mu.Lock()
	f.casCalls++
	f.lastLeaseTTLMS = req.TTLMS
	casFn := f.casFn
	if casFn != nil {
		f.mu.Unlock()
		return casFn(ctx, req)
	}
	defer f.mu.Unlock()
	if !f.leaseExpires.IsZero() && time.Now().After(f.leaseExpires) {
		f.leaseValue = nil
	}
	exists := len(f.leaseValue) > 0
	if req.ExpectedExists != exists {
		return rhiza.KVMutationResponse{MutationReceipt: rhiza.MutationReceipt{Status: rhiza.MutationCommitted, Applied: false, Slot: 1}}, nil
	}
	f.leaseValue = append([]byte(nil), req.Value...)
	if req.TTLMS > 0 {
		f.leaseExpires = time.Now().Add(time.Duration(req.TTLMS) * time.Millisecond)
	} else {
		f.leaseExpires = time.Time{}
	}
	return rhiza.KVMutationResponse{MutationReceipt: rhiza.MutationReceipt{Status: rhiza.MutationCommitted, Applied: true, Slot: 1}}, nil
}

func TestMigrateManagedStartupFastPathSkipsExistingSchema(t *testing.T) {
	db := &fakeManagedStartupDB{migrated: true}
	var migrateCalls atomic.Int32
	err := migrateManagedStartupWithConfig(t.Context(), db, "node-0", time.Second, 5*time.Millisecond, func(context.Context, storage.Database) error {
		migrateCalls.Add(1)
		return nil
	})
	if err != nil {
		t.Fatalf("migrateManagedStartupWithConfig: %v", err)
	}
	if migrateCalls.Load() != 0 || db.casCalls != 0 || db.linQueries != 1 {
		t.Fatalf("unexpected fast-path calls: migrate=%d cas=%d linQueries=%d", migrateCalls.Load(), db.casCalls, db.linQueries)
	}
}

func TestMigrateManagedStartupLeaseWinnerAndFollowers(t *testing.T) {
	db := &fakeManagedStartupDB{}
	var migrateCalls atomic.Int32
	migrateStarted := make(chan struct{})
	allowFinish := make(chan struct{})

	migrateFn := func(context.Context, storage.Database) error {
		migrateCalls.Add(1)
		close(migrateStarted)
		<-allowFinish
		db.mu.Lock()
		db.migrated = true
		db.mu.Unlock()
		return nil
	}

	var wg sync.WaitGroup
	errs := make([]error, 3)
	for i := range 3 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = migrateManagedStartupWithConfig(t.Context(), db, "node-"+string(rune('0'+idx)), 5*time.Second, 5*time.Millisecond, migrateFn)
		}(i)
	}

	<-migrateStarted
	time.Sleep(25 * time.Millisecond)
	close(allowFinish)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("node %d failed: %v", i, err)
		}
	}
	if migrateCalls.Load() != 1 {
		t.Fatalf("migrateCalls=%d, want 1", migrateCalls.Load())
	}
	db.mu.Lock()
	localQueries := db.localQueries
	db.mu.Unlock()
	if localQueries == 0 {
		t.Fatal("expected followers to poll CheckSchemaLocal")
	}
}

func TestMigrateManagedStartupLeaseExpiryFailover(t *testing.T) {
	db := &fakeManagedStartupDB{}
	var attempts atomic.Int32
	firstStarted := make(chan struct{})
	allowFirstFail := make(chan struct{})
	migrateFn := func(context.Context, storage.Database) error {
		if attempts.Add(1) == 1 {
			close(firstStarted)
			<-allowFirstFail
			return errors.New("initial holder crashed")
		}
		db.mu.Lock()
		db.migrated = true
		db.mu.Unlock()
		return nil
	}

	winnerErr := make(chan error, 1)
	go func() {
		winnerErr <- migrateManagedStartupWithConfig(t.Context(), db, "node-0", 40*time.Millisecond, 5*time.Millisecond, migrateFn)
	}()

	<-firstStarted
	followerErr := make(chan error, 1)
	go func() {
		followerErr <- migrateManagedStartupWithConfig(t.Context(), db, "node-1", 40*time.Millisecond, 5*time.Millisecond, migrateFn)
	}()

	// Wait until follower has attempted KVCAS and observed the active lease.
	deadline := time.Now().Add(time.Second)
	for {
		db.mu.Lock()
		casCalls := db.casCalls
		db.mu.Unlock()
		if casCalls >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("follower never observed active lease")
		}
		time.Sleep(2 * time.Millisecond)
	}

	close(allowFirstFail)
	if err := <-winnerErr; err == nil {
		t.Fatal("expected initial holder failure")
	}
	if err := <-followerErr; err != nil {
		t.Fatalf("follower failover failed: %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("attempts=%d, want 2", attempts.Load())
	}
}

func TestMigrateManagedStartupPreservesContextErrWhenCheckSchemaReturnsNonContextError(t *testing.T) {
	t.Run("fast_path_canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		db := &fakeManagedStartupDB{}
		var migrateCalls atomic.Int32
		err := migrateManagedStartupWithConfig(ctx, db, "node-0", time.Second, 5*time.Millisecond, func(context.Context, storage.Database) error {
			migrateCalls.Add(1)
			return nil
		})
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err=%v, want errors.Is(context.Canceled)", err)
		}
		if !strings.Contains(err.Error(), "schema version is unavailable") {
			t.Fatalf("err=%v, want underlying schema check error preserved", err)
		}
		if got := startupErrorClass(err); got != "canceled" {
			t.Fatalf("startupErrorClass=%q, want canceled", got)
		}
		if migrateCalls.Load() != 0 || db.casCalls != 0 {
			t.Fatalf("unexpected calls: migrate=%d cas=%d", migrateCalls.Load(), db.casCalls)
		}
	})

	t.Run("fast_path_deadline_exceeded", func(t *testing.T) {
		ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer cancel()

		db := &fakeManagedStartupDB{}
		var migrateCalls atomic.Int32
		err := migrateManagedStartupWithConfig(ctx, db, "node-0", time.Second, 5*time.Millisecond, func(context.Context, storage.Database) error {
			migrateCalls.Add(1)
			return nil
		})
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err=%v, want errors.Is(context.DeadlineExceeded)", err)
		}
		if !strings.Contains(err.Error(), "schema version is unavailable") {
			t.Fatalf("err=%v, want underlying schema check error preserved", err)
		}
		if got := startupErrorClass(err); got != "deadline" {
			t.Fatalf("startupErrorClass=%q, want deadline", got)
		}
		if migrateCalls.Load() != 0 || db.casCalls != 0 {
			t.Fatalf("unexpected calls: migrate=%d cas=%d", migrateCalls.Load(), db.casCalls)
		}
	})

	t.Run("follower_linearizable_confirm_canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var linCalls atomic.Int32
		db := &fakeManagedStartupDB{
			leaseValue:   []byte("other-node"),
			leaseExpires: time.Now().Add(time.Minute),
			queryFn: func(_ context.Context, req rhiza.QueryRequest) (rhiza.QueryResponse, error) {
				if req.Consistency == rhiza.ConsistencyLocal {
					return rhiza.QueryResponse{Rows: [][]any{{int64(1)}}}, nil
				}
				if linCalls.Add(1) == 2 {
					cancel()
				}
				return rhiza.QueryResponse{}, nil
			},
		}
		var migrateCalls atomic.Int32
		err := migrateManagedStartupWithConfig(ctx, db, "node-1", time.Second, 5*time.Millisecond, func(context.Context, storage.Database) error {
			migrateCalls.Add(1)
			return nil
		})
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err=%v, want errors.Is(context.Canceled)", err)
		}
		if !strings.Contains(err.Error(), "schema version is unavailable") {
			t.Fatalf("err=%v, want underlying schema check error preserved", err)
		}
		if got := startupErrorClass(err); got != "canceled" {
			t.Fatalf("startupErrorClass=%q, want canceled", got)
		}
		if migrateCalls.Load() != 0 || db.casCalls != 1 || db.localQueries != 1 || db.linQueries != 2 {
			t.Fatalf("unexpected calls: migrate=%d cas=%d local=%d lin=%d", migrateCalls.Load(), db.casCalls, db.localQueries, db.linQueries)
		}
	})

	t.Run("follower_local_check_canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		localErr := errors.New("local store unavailable")
		db := &fakeManagedStartupDB{
			leaseValue:   []byte("other-node"),
			leaseExpires: time.Now().Add(time.Minute),
			queryFn: func(_ context.Context, req rhiza.QueryRequest) (rhiza.QueryResponse, error) {
				if req.Consistency == rhiza.ConsistencyLocal {
					cancel()
					return rhiza.QueryResponse{}, localErr
				}
				return rhiza.QueryResponse{}, nil
			},
		}
		var migrateCalls atomic.Int32
		err := migrateManagedStartupWithConfig(ctx, db, "node-1", time.Second, 5*time.Millisecond, func(context.Context, storage.Database) error {
			migrateCalls.Add(1)
			return nil
		})
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err=%v, want errors.Is(context.Canceled)", err)
		}
		if !errors.Is(err, localErr) {
			t.Fatalf("err=%v, want errors.Is(localErr)", err)
		}
		if got := startupErrorClass(err); got != "canceled" {
			t.Fatalf("startupErrorClass=%q, want canceled", got)
		}
		if migrateCalls.Load() != 0 || db.casCalls != 1 || db.localQueries != 1 || db.linQueries != 1 {
			t.Fatalf("unexpected calls: migrate=%d cas=%d local=%d lin=%d", migrateCalls.Load(), db.casCalls, db.localQueries, db.linQueries)
		}
	})
}

func TestMigrateManagedStartupSubMillisecondLeaseTTLClamped(t *testing.T) {
	db := &fakeManagedStartupDB{}
	var attempts atomic.Int32
	migrateFn := func(context.Context, storage.Database) error {
		if attempts.Add(1) == 1 {
			return errors.New("initial holder crashed")
		}
		db.mu.Lock()
		db.migrated = true
		db.mu.Unlock()
		return nil
	}

	if err := migrateManagedStartupWithConfig(t.Context(), db, "node-0", 500*time.Microsecond, 5*time.Millisecond, migrateFn); err == nil {
		t.Fatal("expected initial holder failure")
	}

	db.mu.Lock()
	ttlMS := db.lastLeaseTTLMS
	db.mu.Unlock()
	if ttlMS < 1 {
		t.Fatalf("lastLeaseTTLMS=%d, want >= 1", ttlMS)
	}

	followerCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := migrateManagedStartupWithConfig(followerCtx, db, "node-1", 500*time.Microsecond, 5*time.Millisecond, migrateFn); err != nil {
		t.Fatalf("follower failover with 500us leaseTTL failed: %v", err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("attempts=%d, want 2", attempts.Load())
	}
}

func TestMigrateManagedStartupKVCASFailures(t *testing.T) {
	t.Run("commit_unknown", func(t *testing.T) {
		db := &fakeManagedStartupDB{
			casFn: func(context.Context, rhiza.KVMutationRequest) (rhiza.KVMutationResponse, error) {
				return rhiza.KVMutationResponse{}, rhiza.ErrCommitUnknown
			},
		}
		var migrateCalls atomic.Int32
		err := migrateManagedStartupWithConfig(t.Context(), db, "node-0", time.Second, 5*time.Millisecond, func(context.Context, storage.Database) error {
			migrateCalls.Add(1)
			return nil
		})
		if !errors.Is(err, rhiza.ErrCommitUnknown) {
			t.Fatalf("err=%v, want errors.Is(rhiza.ErrCommitUnknown)", err)
		}
		if migrateCalls.Load() != 0 || db.casCalls != 1 {
			t.Fatalf("unexpected calls: migrate=%d cas=%d", migrateCalls.Load(), db.casCalls)
		}
	})

	t.Run("mutation_rejected", func(t *testing.T) {
		db := &fakeManagedStartupDB{
			casFn: func(context.Context, rhiza.KVMutationRequest) (rhiza.KVMutationResponse, error) {
				return rhiza.KVMutationResponse{
					MutationReceipt: rhiza.MutationReceipt{
						Status:    rhiza.MutationRejected,
						ErrorCode: rhiza.MutationErrorCodePreconditionFailed,
					},
				}, nil
			},
		}
		var migrateCalls atomic.Int32
		err := migrateManagedStartupWithConfig(t.Context(), db, "node-0", time.Second, 5*time.Millisecond, func(context.Context, storage.Database) error {
			migrateCalls.Add(1)
			return nil
		})
		if err == nil || !strings.Contains(err.Error(), "acquire schema migration lease") || !strings.Contains(err.Error(), string(rhiza.MutationRejected)) {
			t.Fatalf("err=%v, want lease acquisition rejection", err)
		}
		if migrateCalls.Load() != 0 || db.casCalls != 1 {
			t.Fatalf("unexpected calls: migrate=%d cas=%d", migrateCalls.Load(), db.casCalls)
		}
	})
}
