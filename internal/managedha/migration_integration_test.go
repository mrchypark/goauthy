package managedha

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/credential"
	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/managedsql"
)

// Keep failed startup evidence specific without logging SQL arguments.
type migrationProbeDatabase struct {
	storage.Database
	t    *testing.T
	host int
}

func (db migrationProbeDatabase) report(ctx context.Context, operation string, elapsed time.Duration, err error) {
	if err == nil {
		return
	}
	_, mutation := managedsql.MutationErrorContext(err)
	remaining := "none"
	if deadline, ok := ctx.Deadline(); ok {
		remaining = time.Until(deadline).String()
	}
	db.t.Logf("migration host=%d operation=%s elapsed=%s caller_error=%v caller_remaining=%s deadline=%t mutation_context=%t error_type=%T error=%v",
		db.host, operation, elapsed, ctx.Err(), remaining, errors.Is(err, context.DeadlineExceeded), mutation, err, err)
}

func (db migrationProbeDatabase) Query(ctx context.Context, req rhiza.QueryRequest) (rhiza.QueryResponse, error) {
	started := time.Now()
	response, err := db.Database.Query(ctx, req)
	db.report(ctx, "query", time.Since(started), err)
	return response, err
}

func (db migrationProbeDatabase) Execute(ctx context.Context, req rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	started := time.Now()
	response, err := db.Database.Execute(ctx, req)
	db.report(ctx, "execute", time.Since(started), err)
	return response, err
}

func TestManagedHostFreshMigration(t *testing.T) {
	started := time.Now()
	hosts := hostFixture(t, "rhiza-managed-request-append-only/v1")
	ctx, cancel := context.WithTimeout(t.Context(), 240*time.Second)
	defer cancel()
	for _, host := range hosts {
		for host.Ready(ctx) != nil {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	t.Logf("hosts admitted after %s", time.Since(started))
	db, err := NewDatabase(hosts[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := (&Runtime{Host: hosts[0]}).Ready(ctx); err == nil {
		t.Fatal("empty schema reported ready")
	}
	if err := storage.Migrate(ctx, migrationProbeDatabase{Database: db, t: t}); err != nil {
		t.Fatalf("managed migration: %v", err)
	}
	t.Logf("initial migration completed after %s", time.Since(started))
	if err := storage.Migrate(ctx, migrationProbeDatabase{Database: db, t: t}); err != nil {
		t.Fatalf("managed migration replay: %v", err)
	}
	if err := (&Runtime{Host: hosts[0]}).Ready(ctx); err != nil {
		t.Fatalf("managed schema readiness: %v", err)
	}
	t.Logf("migration replay and readiness completed after %s", time.Since(started))
	users, err := identity.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	password, err := credential.Hash([]byte("correct password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := users.BootstrapUser(ctx, "subject-1", "alice", password); err != nil {
		t.Fatal(err)
	}
	auth, err := users.Authenticate(ctx, "alice", []byte("correct password"))
	if err != nil || auth.Subject != "subject-1" {
		t.Fatalf("authentication=%+v err=%v", auth, err)
	}
	if _, err := users.Authenticate(ctx, "alice", []byte("wrong password")); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("wrong password err=%v", err)
	}
	result, err := db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT COUNT(*) FROM goauthy_schema_migrations WHERE version=117", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 1 || result.Rows[0][0] != int64(1) {
		t.Fatalf("migration version=%+v err=%v", result, err)
	}
}

func waitHostReadyForTest(ctx context.Context, host *managedsql.Host) error {
	for {
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := host.Ready(probeCtx)
		cancel()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return fmt.Errorf("%w (%v)", ctx.Err(), err)
		}
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("%w (%v)", ctx.Err(), err)
		case <-timer.C:
		}
	}
}

func TestManagedHostStaggeredConcurrentStartupMigration(t *testing.T) {
	t.Run("concurrent Migrate via RetryingDatabase", func(t *testing.T) {
		hosts := hostFixture(t, "rhiza-managed-request-append-only/v1")
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
		defer cancel()

		var wg sync.WaitGroup
		errs := make([]error, len(hosts))
		for i, host := range hosts {
			wg.Add(1)
			go func(idx int, h *managedsql.Host) {
				defer wg.Done()
				if idx > 0 {
					timer := time.NewTimer(time.Duration(idx) * 400 * time.Millisecond)
					select {
					case <-ctx.Done():
						timer.Stop()
						errs[idx] = ctx.Err()
						return
					case <-timer.C:
					}
				}
				if err := waitHostReadyForTest(ctx, h); err != nil {
					errs[idx] = fmt.Errorf("host %d ready: %w", idx, err)
					return
				}
				db, err := NewRetryingDatabase(h)
				if err != nil {
					errs[idx] = fmt.Errorf("host %d db: %w", idx, err)
					return
				}
				probeDB := migrationProbeDatabase{Database: db, t: t, host: idx}
				for {
					err := storage.Migrate(ctx, probeDB)
					if err == nil {
						break
					}
					if !errors.Is(err, rhiza.ErrNotReady) || ctx.Err() != nil {
						errs[idx] = fmt.Errorf("host %d migrate: %w", idx, err)
						return
					}
					if readyErr := waitHostReadyForTest(ctx, h); readyErr != nil {
						errs[idx] = fmt.Errorf("host %d migrate wait ready after %v: %w", idx, err, readyErr)
						return
					}
				}
				if err := storage.CheckSchema(ctx, db); err != nil {
					errs[idx] = fmt.Errorf("host %d check schema: %w", idx, err)
					return
				}
			}(i, host)
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("staggered concurrent host %d failed: %v", i, err)
			}
		}
	})

	t.Run("KV-lease coordinated startup migration", func(t *testing.T) {
		hosts := hostFixture(t, "rhiza-managed-request-append-only/v1")
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
		defer cancel()

		leaseKey := fmt.Sprintf("goauthy/startup/schema-lease/v%d", storage.SchemaVersion())
		var migrateWinners atomic.Int32
		var wg sync.WaitGroup
		errs := make([]error, len(hosts))
		for i, host := range hosts {
			wg.Add(1)
			go func(idx int, h *managedsql.Host) {
				defer wg.Done()
				if idx > 0 {
					timer := time.NewTimer(time.Duration(idx) * 400 * time.Millisecond)
					select {
					case <-ctx.Done():
						timer.Stop()
						errs[idx] = ctx.Err()
						return
					case <-timer.C:
					}
				}
				if err := waitHostReadyForTest(ctx, h); err != nil {
					errs[idx] = fmt.Errorf("host %d ready: %w", idx, err)
					return
				}
				db, err := NewRetryingDatabase(h)
				if err != nil {
					errs[idx] = fmt.Errorf("host %d db: %w", idx, err)
					return
				}
				if err := storage.CheckSchema(ctx, db); err == nil {
					return
				}
				for {
					// Use a 180s lease TTL in this integration test so -race
					// instrumentation does not outlive the lease before the
					// single winner finishes all 116 schema migrations.
					cas, err := db.KVCAS(ctx, rhiza.KVMutationRequest{
						RequestID:      fmt.Sprintf("lease-%d-%s", idx, rand.Text()),
						Key:            leaseKey,
						Value:          []byte(fmt.Sprintf("node-%d", idx)),
						ExpectedExists: false,
						TTLMS:          180_000,
					})
					if err != nil {
						errs[idx] = fmt.Errorf("host %d KVCAS: %w", idx, err)
						return
					}
					if cas.Applied {
						migrateWinners.Add(1)
						if err := storage.Migrate(ctx, migrationProbeDatabase{Database: db, t: t, host: idx}); err != nil {
							errs[idx] = fmt.Errorf("host %d migrate: %w", idx, err)
							return
						}
						return
					}
					for {
						if err := storage.CheckSchemaLocal(ctx, db); err == nil {
							if err := storage.CheckSchema(ctx, db); err == nil {
								return
							}
						}
						if ctx.Err() != nil {
							errs[idx] = ctx.Err()
							return
						}
						timer := time.NewTimer(250 * time.Millisecond)
						select {
						case <-ctx.Done():
							timer.Stop()
							errs[idx] = ctx.Err()
							return
						case <-timer.C:
						}
						kv, kvErr := db.KVGet(ctx, rhiza.KVGetRequest{
							Key:         leaseKey,
							Consistency: rhiza.ConsistencyLocal,
						})
						if kvErr == nil && !kv.Found {
							break
						}
					}
				}
			}(i, host)
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("KV-lease host %d failed: %v", i, err)
			}
		}
		if got := migrateWinners.Load(); got != 1 {
			t.Fatalf("migrateWinners=%d, want 1", got)
		}
	})
}
