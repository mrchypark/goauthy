package managedha

import (
	"context"
	"errors"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/managedsql"
	"github.com/mrchypark/rhiza/pkg/quepaxa"
)

const (
	defaultRetryMaxAttempts    = 20
	defaultRetryInitialBackoff = 25 * time.Millisecond
	defaultRetryMaxBackoff     = 500 * time.Millisecond
)

// RetryingDatabase wraps *Database to retry bounded, pre-submission managed
// admission-contention errors in rhiza@v0.27.6 while keeping Database's 1:1
// request-recovery and error-classification semantics untouched.
type RetryingDatabase struct {
	db             *Database
	maxAttempts    int
	initialBackoff time.Duration
	maxBackoff     time.Duration
	sleep          func(context.Context, time.Duration) error
}

// NewRetryingDatabase wraps a managedsql.Host with bounded pre-submission
// admission-contention retries.
func NewRetryingDatabase(host *managedsql.Host) (*RetryingDatabase, error) {
	db, err := NewDatabase(host)
	if err != nil {
		return nil, err
	}
	return newRetryingDatabase(db), nil
}

func newRetryingDatabase(db *Database) *RetryingDatabase {
	return &RetryingDatabase{
		db:             db,
		maxAttempts:    defaultRetryMaxAttempts,
		initialBackoff: defaultRetryInitialBackoff,
		maxBackoff:     defaultRetryMaxBackoff,
		sleep:          sleepWithContext,
	}
}

func (r *RetryingDatabase) inner() (*Database, error) {
	if r == nil || r.db == nil {
		return nil, errors.New("managed database is required")
	}
	return r.db, nil
}

func (r *RetryingDatabase) Execute(ctx context.Context, req rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	db, err := r.inner()
	if err != nil {
		return rhiza.ExecuteResponse{}, err
	}
	return retryOperation(ctx, r, func() (rhiza.ExecuteResponse, error) {
		return db.Execute(ctx, req)
	})
}

func (r *RetryingDatabase) Query(ctx context.Context, req rhiza.QueryRequest) (rhiza.QueryResponse, error) {
	db, err := r.inner()
	if err != nil {
		return rhiza.QueryResponse{}, err
	}
	if req.Consistency != rhiza.ConsistencyLinearizable {
		return db.Query(ctx, req)
	}
	return retryOperation(ctx, r, func() (rhiza.QueryResponse, error) {
		return db.Query(ctx, req)
	})
}

func (r *RetryingDatabase) KVGet(ctx context.Context, req rhiza.KVGetRequest) (rhiza.KVGetResponse, error) {
	db, err := r.inner()
	if err != nil {
		return rhiza.KVGetResponse{}, err
	}
	if req.Consistency != rhiza.ConsistencyLinearizable {
		return db.KVGet(ctx, req)
	}
	return retryOperation(ctx, r, func() (rhiza.KVGetResponse, error) {
		return db.KVGet(ctx, req)
	})
}

func (r *RetryingDatabase) KVCAS(ctx context.Context, req rhiza.KVMutationRequest) (rhiza.KVMutationResponse, error) {
	db, err := r.inner()
	if err != nil {
		return rhiza.KVMutationResponse{}, err
	}
	return retryOperation(ctx, r, func() (rhiza.KVMutationResponse, error) {
		return db.KVCAS(ctx, req)
	})
}

func (r *RetryingDatabase) RequestStatus(ctx context.Context, req rhiza.RequestStatusRequest) (rhiza.RequestStatusResponse, error) {
	db, err := r.inner()
	if err != nil {
		return rhiza.RequestStatusResponse{}, err
	}
	return db.RequestStatus(ctx, req)
}

func (r *RetryingDatabase) ResolveExecute(ctx context.Context, req rhiza.ExecuteRequest) (rhiza.ResolveExecuteResult, error) {
	db, err := r.inner()
	if err != nil {
		return rhiza.ResolveExecuteResult{}, err
	}
	return db.ResolveExecute(ctx, req)
}

func retryOperation[T any](ctx context.Context, r *RetryingDatabase, op func() (T, error)) (T, error) {
	maxAttempts := r.maxAttempts
	if maxAttempts < 1 {
		maxAttempts = defaultRetryMaxAttempts
	}
	initial := r.initialBackoff
	if initial <= 0 {
		initial = defaultRetryInitialBackoff
	}
	maxBackoff := r.maxBackoff
	if maxBackoff < initial {
		maxBackoff = initial
	}
	sleep := r.sleep
	if sleep == nil {
		sleep = sleepWithContext
	}

	backoff := initial
	for attempt := 0; ; attempt++ {
		resp, err := op()
		if !isTransientManagedAdmissionContention(ctx, err) || attempt+1 >= maxAttempts {
			return resp, err
		}
		delay := jitteredBackoff(backoff)
		if sleepErr := sleep(ctx, delay); sleepErr != nil {
			return resp, errors.Join(err, sleepErr)
		}
		if backoff < maxBackoff {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

func isTransientManagedAdmissionContention(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	if errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, rhiza.ErrCommitUnknown) ||
		errors.Is(err, rhiza.ErrVoterStateLost) ||
		errors.Is(err, rhiza.ErrVoterEnrollmentRequired) ||
		errors.Is(err, rhiza.ErrRequestConflict) ||
		errors.Is(err, rhiza.ErrInvalidRequest) ||
		errors.Is(err, quepaxa.ErrReconfigurationDrain) {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "internal application has unresolved certified history") ||
		strings.Contains(msg, "managed runtime has unapplied or unresolved history") ||
		strings.Contains(msg, "history changed during application inspection") ||
		strings.Contains(msg, "initial admission runtime cut changed")
}

func jitteredBackoff(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	half := base / 2
	if half <= 0 {
		return base
	}
	return half + time.Duration(rand.Int64N(int64(base-half)+1))
}

func sleepWithContext(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		if ctx != nil {
			return ctx.Err()
		}
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	if ctx == nil {
		<-timer.C
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
