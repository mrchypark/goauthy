package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/mrchypark/goauthy/internal/managedha"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/managedruntime"
	"github.com/mrchypark/rhiza/pkg/operator"
)

const (
	managedSchemaLeaseTTL     = 60 * time.Second
	managedSchemaPollInterval = 250 * time.Millisecond
)

type appDatabase interface {
	storage.Database
	KVGet(context.Context, rhiza.KVGetRequest) (rhiza.KVGetResponse, error)
	KVCAS(context.Context, rhiza.KVMutationRequest) (rhiza.KVMutationResponse, error)
}

type appStorage struct {
	db           appDatabase
	nodeID       string
	membership   storage.MembershipProvider
	managed      *managedha.Runtime
	guarded      bool
	waitReady    func(context.Context, time.Duration) error
	ready        func(context.Context) error
	close        func() error
	metrics      http.Handler
	closeTimeout time.Duration
}

// Keep the operator challenge and embedded LiveBlueGreen handoff routes
// outside the issuer path and application middleware.
// The host checks the admin bearer and obtains fresh quorum evidence.
func (s *appStorage) withRecoveryProbe(next http.Handler) http.Handler {
	if !s.guarded {
		return next
	}
	return managedruntime.LiveHandoffHandler(
		next,
		s.managed.Host.GuardProbe,
		s.managed.Host.AuthorizeGuardAdmin,
		managedruntime.LiveHandoffOptions{
			// Bound queued handoff wait below http.Server.WriteTimeout (60s) so
			// stalled cutovers return a clean 503 instead of aborting the socket.
			Wait: 45 * time.Second,
		},
	)
}

func openAppStorage(ctx context.Context, cfg rhiza.Config, managed bool) (*appStorage, error) {
	return openAppStorageWithEnv(ctx, cfg, managed, os.Getenv)
}

func openAppStorageWithEnv(ctx context.Context, cfg rhiza.Config, managed bool, getenv func(string) string) (*appStorage, error) {
	if managed {
		req, err := managedBootstrapRequest(getenv)
		if err != nil {
			return nil, err
		}
		rt, err := managedha.Open(ctx, req)
		if err != nil {
			return nil, err
		}
		db, err := managedha.NewRetryingDatabase(rt.Host)
		if err != nil {
			return nil, errors.Join(err, rt.Close())
		}
		nodeID := rt.LocalNodeID()
		if nodeID == "" {
			return nil, errors.Join(errors.New("managed local node ID is required"), rt.Close())
		}
		return &appStorage{
			db:         db,
			nodeID:     nodeID,
			membership: rt,
			managed:    rt,
			guarded:    req.Profile.HasGuardProfile(),
			waitReady: func(waitCtx context.Context, timeout time.Duration) error {
				return waitForManagedHostReady(waitCtx, timeout, rt.Host.Ready)
			},
			ready:   rt.Ready,
			close:   rt.Close,
			metrics: http.NotFoundHandler(),
		}, nil
	}
	if getenv(operator.GenerationGuardEnv) != "" {
		return nil, errors.New("Rhiza generation guard requires managed HA")
	}
	db, err := rhiza.Open(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &appStorage{
		db:         db,
		nodeID:     cfg.NodeID,
		membership: storage.StaticMembershipProvider(cfg.NodeID, rhizaMemberIDs(cfg)),
		waitReady: func(waitCtx context.Context, timeout time.Duration) error {
			return waitForRhizaReady(waitCtx, timeout, db.Ready)
		},
		ready:        func(readyCtx context.Context) error { return storage.Ready(readyCtx, db) },
		close:        db.Close,
		metrics:      db.Handler(),
		closeTimeout: storageCloseTimeout(cfg),
	}, nil
}

func waitForManagedHostReady(ctx context.Context, timeout time.Duration, ready func(context.Context) error) error {
	if ctx == nil || timeout <= 0 || ready == nil {
		return errors.New("invalid rhiza readiness wait")
	}
	startupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	probeTimeout := min(5*time.Second, timeout)
	var lastErr error
	for {
		probeCtx, probeCancel := context.WithTimeout(startupCtx, probeTimeout)
		err := ready(probeCtx)
		probeCancel()
		if err == nil {
			return nil
		}
		lastErr = err
		if startupCtx.Err() != nil {
			return fmt.Errorf("wait for rhiza readiness: %w (%v)", startupCtx.Err(), lastErr)
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-startupCtx.Done():
			timer.Stop()
			return fmt.Errorf("wait for rhiza readiness: %w (%v)", startupCtx.Err(), lastErr)
		case <-timer.C:
		}
	}
}

func closeAppStorage(backend *appStorage, closeAllowed bool, current error) error {
	if !closeAllowed || backend == nil || backend.close == nil {
		return current
	}
	timeout := backend.closeTimeout
	if timeout == 0 {
		timeout = rhizaShutdownTimeout
	}
	return errors.Join(current, closeWithin(backend.close, timeout))
}

func storageCloseTimeout(cfg rhiza.Config) time.Duration {
	if cfg.Local && cfg.ObjStoreDurability == rhiza.ObjectStoreDurabilityAsync {
		return rhizaAsyncShutdownTimeout
	}
	return rhizaShutdownTimeout
}

func migrateManagedStartup(ctx context.Context, db appDatabase, nodeID string) error {
	return migrateManagedStartupWithConfig(ctx, db, nodeID, managedSchemaLeaseTTL, managedSchemaPollInterval, storage.Migrate)
}

func migrateManagedStartupWithConfig(
	ctx context.Context,
	db appDatabase,
	nodeID string,
	leaseTTL time.Duration,
	pollInterval time.Duration,
	migrateFn func(context.Context, storage.Database) error,
) error {
	if ctx == nil {
		return errors.New("migration context is required")
	}
	if storage.IsNilDatabase(db) {
		return errors.New("migration database is required")
	}
	if leaseTTL <= 0 {
		leaseTTL = managedSchemaLeaseTTL
	} else if leaseTTL < time.Millisecond {
		leaseTTL = time.Millisecond
	}
	if pollInterval <= 0 {
		pollInterval = managedSchemaPollInterval
	}
	if migrateFn == nil {
		migrateFn = storage.Migrate
	}
	if err := storage.CheckSchema(ctx, db); err == nil {
		return nil
	} else if ctx.Err() != nil {
		return errors.Join(err, ctx.Err())
	}

	leaseKey := fmt.Sprintf("goauthy/startup/schema-lease/v%d", storage.SchemaVersion())
	leaseValue := []byte(nodeID)
	if len(leaseValue) == 0 {
		leaseValue = []byte("managed-startup")
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		cas, err := db.KVCAS(ctx, rhiza.KVMutationRequest{
			RequestID:      "goauthy-schema-lease-" + rand.Text(),
			Key:            leaseKey,
			Value:          leaseValue,
			ExpectedExists: false,
			TTLMS:          leaseTTL.Milliseconds(),
		})
		if err != nil {
			return err
		}
		if cas.Status != rhiza.MutationCommitted {
			return fmt.Errorf("acquire schema migration lease: status=%s code=%s", cas.Status, cas.ErrorCode)
		}
		if cas.Applied {
			return migrateFn(ctx, db)
		}

		// Another pod holds the migration lease. Poll locally until schema
		// converges, then verify linearizably; if the lease expires/disappears
		// before convergence, loop back to re-attempt KVCAS takeover.
		for {
			if err := storage.CheckSchemaLocal(ctx, db); err == nil {
				if err := storage.CheckSchema(ctx, db); err == nil {
					return nil
				} else if ctx.Err() != nil {
					return errors.Join(err, ctx.Err())
				}
			} else if ctx.Err() != nil {
				return errors.Join(err, ctx.Err())
			}

			timer := time.NewTimer(pollInterval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}

			kv, kvErr := db.KVGet(ctx, rhiza.KVGetRequest{
				Key:         leaseKey,
				Consistency: rhiza.ConsistencyLocal,
			})
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if kvErr == nil && !kv.Found {
				break
			}
		}
	}
}
