package managedha

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/managedsql"
	"github.com/mrchypark/rhiza/pkg/network"
	"github.com/mrchypark/rhiza/pkg/quepaxa"
)

var (
	_ storage.Database = (*RetryingDatabase)(nil)
	_ interface {
		RequestStatus(context.Context, rhiza.RequestStatusRequest) (rhiza.RequestStatusResponse, error)
		ResolveExecute(context.Context, rhiza.ExecuteRequest) (rhiza.ResolveExecuteResult, error)
		KVGet(context.Context, rhiza.KVGetRequest) (rhiza.KVGetResponse, error)
		KVCAS(context.Context, rhiza.KVMutationRequest) (rhiza.KVMutationResponse, error)
	} = (*RetryingDatabase)(nil)
)

type retryStubHost struct {
	mu          sync.Mutex
	executeErrs []error
	queryErrs   []error
	kvGetErrs   []error
	kvCASErrs   []error
	statusErrs  []error
	recoverErrs []error

	executeCalls   int
	queryCalls     int
	queryReqs      []rhiza.QueryRequest
	queryContexts  []context.Context
	queryResponses []rhiza.QueryResponse
	kvGetCalls     int
	kvCASCalls     int
	statusCalls    int
	recoverCalls   int
}

func popErr(errs *[]error) error {
	if len(*errs) == 0 {
		return nil
	}
	err := (*errs)[0]
	*errs = (*errs)[1:]
	return err
}

func (h *retryStubHost) Execute(_ context.Context, _ rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.executeCalls++
	if err := popErr(&h.executeErrs); err != nil {
		return rhiza.ExecuteResponse{}, err
	}
	return rhiza.ExecuteResponse{MutationReceipt: rhiza.MutationReceipt{Status: rhiza.MutationCommitted, Slot: 1}}, nil
}

func (h *retryStubHost) Query(ctx context.Context, req rhiza.QueryRequest) (rhiza.QueryResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.queryCalls++
	h.queryReqs = append(h.queryReqs, req)
	h.queryContexts = append(h.queryContexts, ctx)
	response := rhiza.QueryResponse{Rows: [][]any{{int64(1)}}}
	if len(h.queryResponses) > 0 {
		response = h.queryResponses[0]
		h.queryResponses = h.queryResponses[1:]
	}
	if err := popErr(&h.queryErrs); err != nil {
		return response, err
	}
	return response, nil
}

type expiringRetryContext struct {
	done chan struct{}
	err  error
}

func newExpiringRetryContext() *expiringRetryContext {
	return &expiringRetryContext{done: make(chan struct{})}
}

func (c *expiringRetryContext) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *expiringRetryContext) Done() <-chan struct{}       { return c.done }
func (c *expiringRetryContext) Err() error                  { return c.err }
func (c *expiringRetryContext) Value(any) any               { return nil }

func (c *expiringRetryContext) expire() {
	c.err = context.DeadlineExceeded
	close(c.done)
}

func (h *retryStubHost) KVGet(_ context.Context, _ rhiza.KVGetRequest) (rhiza.KVGetResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.kvGetCalls++
	if err := popErr(&h.kvGetErrs); err != nil {
		return rhiza.KVGetResponse{}, err
	}
	return rhiza.KVGetResponse{Found: true, Value: []byte("ok")}, nil
}

func (h *retryStubHost) KVMutate(_ context.Context, _ string, _ rhiza.KVMutationRequest) (rhiza.KVMutationResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.kvCASCalls++
	if err := popErr(&h.kvCASErrs); err != nil {
		return rhiza.KVMutationResponse{}, err
	}
	return rhiza.KVMutationResponse{MutationReceipt: rhiza.MutationReceipt{Status: rhiza.MutationCommitted, Applied: true, Slot: 2}}, nil
}

func (h *retryStubHost) RequestStatus(_ context.Context, _ rhiza.RequestStatusRequest) (rhiza.RequestStatusResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.statusCalls++
	if err := popErr(&h.statusErrs); err != nil {
		return rhiza.RequestStatusResponse{}, err
	}
	return rhiza.RequestStatusResponse{State: rhiza.RequestStateCommitted}, nil
}

func (h *retryStubHost) RecoverRequest(_ context.Context, req rhiza.RequestStatusRequest) (managedsql.RecoveryResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.recoverCalls++
	if err := popErr(&h.recoverErrs); err != nil {
		return managedsql.RecoveryResult{}, err
	}
	return managedsql.RecoveryResult{
		Kind:      rhiza.RequestKindSQL,
		RequestID: []byte(req.RequestID),
		SQL: &rhiza.ExecuteResponse{
			MutationReceipt: rhiza.MutationReceipt{Status: rhiza.MutationCommitted, Slot: 3},
		},
	}, nil
}

func fastRetryingDB(h managedHost) *RetryingDatabase {
	r := newRetryingDatabase(&Database{host: h})
	r.maxAttempts = 6
	r.initialBackoff = time.Millisecond
	r.maxBackoff = 4 * time.Millisecond
	r.sleep = func(ctx context.Context, _ time.Duration) error {
		if ctx != nil {
			return ctx.Err()
		}
		return nil
	}
	return r
}

func TestNewRetryingDatabaseRejectsNil(t *testing.T) {
	if _, err := NewRetryingDatabase(nil); err == nil {
		t.Fatal("nil host accepted")
	}
}

func TestNilRetryingDatabaseFailsClosed(t *testing.T) {
	for _, db := range []*RetryingDatabase{nil, {}} {
		if _, err := db.Execute(t.Context(), rhiza.ExecuteRequest{RequestID: "r1", SQL: "SELECT 1"}); err == nil {
			t.Fatal("Execute accepted nil database")
		}
		if _, err := db.Query(t.Context(), rhiza.QueryRequest{SQL: "SELECT 1"}); err == nil {
			t.Fatal("Query accepted nil database")
		}
		if _, err := db.KVGet(t.Context(), rhiza.KVGetRequest{Key: "k"}); err == nil {
			t.Fatal("KVGet accepted nil database")
		}
		if _, err := db.KVCAS(t.Context(), rhiza.KVMutationRequest{RequestID: "r2", Key: "k"}); err == nil {
			t.Fatal("KVCAS accepted nil database")
		}
		if _, err := db.RequestStatus(t.Context(), rhiza.RequestStatusRequest{Kind: rhiza.RequestKindSQL, RequestID: "r3"}); err == nil {
			t.Fatal("RequestStatus accepted nil database")
		}
		if _, err := db.ResolveExecute(t.Context(), rhiza.ExecuteRequest{RequestID: "r4", SQL: "SELECT 1"}); err == nil {
			t.Fatal("ResolveExecute accepted nil database")
		}
	}
}

func TestRetryingDatabaseRetriesTransientAdmissionContention(t *testing.T) {
	transientMsgs := []error{
		errors.New("internal application has unresolved certified history: target=18 recorded=18 certified=18 applied=18"),
		errors.Join(rhiza.ErrNotReady, errors.New("internal application has unresolved certified history: target=5 recorded=5 certified=5 applied=5")),
		errors.New("managed runtime has unapplied or unresolved history"),
		errors.New("history changed during application inspection"),
		errors.New("initial admission runtime cut changed"),
	}

	t.Run("Execute retries and preserves fingerprint", func(t *testing.T) {
		h := &retryStubHost{executeErrs: append([]error(nil), transientMsgs...)}
		db := fastRetryingDB(h)
		req := rhiza.ExecuteRequest{RequestID: "retry-exec", SQL: "INSERT INTO t VALUES (1)"}
		resp, err := db.Execute(t.Context(), req)
		if err != nil {
			t.Fatalf("Execute failed after transient contention: %v", err)
		}
		if resp.Status != rhiza.MutationCommitted || h.executeCalls != len(transientMsgs)+1 {
			t.Fatalf("resp=%+v calls=%d, want %d", resp, h.executeCalls, len(transientMsgs)+1)
		}
	})

	t.Run("Linearizable Query retries", func(t *testing.T) {
		h := &retryStubHost{queryErrs: append([]error(nil), transientMsgs...)}
		db := fastRetryingDB(h)
		resp, err := db.Query(t.Context(), rhiza.QueryRequest{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLinearizable})
		if err != nil || len(resp.Rows) != 1 || h.queryCalls != len(transientMsgs)+1 {
			t.Fatalf("resp=%+v err=%v calls=%d", resp, err, h.queryCalls)
		}
	})

	t.Run("KVCAS retries", func(t *testing.T) {
		h := &retryStubHost{kvCASErrs: append([]error(nil), transientMsgs...)}
		db := fastRetryingDB(h)
		resp, err := db.KVCAS(t.Context(), rhiza.KVMutationRequest{RequestID: "retry-cas", Key: "k", Value: []byte("v")})
		if err != nil || !resp.Applied || h.kvCASCalls != len(transientMsgs)+1 {
			t.Fatalf("resp=%+v err=%v calls=%d", resp, err, h.kvCASCalls)
		}
	})

	t.Run("Linearizable KVGet retries", func(t *testing.T) {
		h := &retryStubHost{kvGetErrs: append([]error(nil), transientMsgs...)}
		db := fastRetryingDB(h)
		resp, err := db.KVGet(t.Context(), rhiza.KVGetRequest{Key: "k", Consistency: rhiza.ConsistencyLinearizable})
		if err != nil || !resp.Found || h.kvGetCalls != len(transientMsgs)+1 {
			t.Fatalf("resp=%+v err=%v calls=%d", resp, err, h.kvGetCalls)
		}
	})

	t.Run("Bounded maxAttempts stops persistent contention", func(t *testing.T) {
		persistent := errors.New("internal application has unresolved certified history: target=9 recorded=9 certified=9 applied=9")
		h := &retryStubHost{executeErrs: []error{persistent, persistent, persistent, persistent}}
		db := fastRetryingDB(h)
		db.maxAttempts = 3
		_, err := db.Execute(t.Context(), rhiza.ExecuteRequest{RequestID: "bounded", SQL: "INSERT INTO t VALUES (1)"})
		if err == nil || !strings.Contains(err.Error(), "unresolved certified history") || h.executeCalls != 3 {
			t.Fatalf("err=%v calls=%d, want 3 attempts", err, h.executeCalls)
		}
	})

	t.Run("Context cancellation during backoff stops retrying", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		h := &retryStubHost{executeErrs: []error{
			errors.New("internal application has unresolved certified history: target=1"),
			errors.New("internal application has unresolved certified history: target=2"),
		}}
		db := newRetryingDatabase(&Database{host: h})
		db.maxAttempts = 5
		db.initialBackoff = 50 * time.Millisecond
		db.maxBackoff = 50 * time.Millisecond
		go func() {
			time.Sleep(10 * time.Millisecond)
			cancel()
		}()
		_, err := db.Execute(ctx, rhiza.ExecuteRequest{RequestID: "cancel-backoff", SQL: "INSERT INTO t VALUES (1)"})
		if !errors.Is(err, context.Canceled) || h.executeCalls != 1 {
			t.Fatalf("err=%v calls=%d, want context.Canceled after 1 attempt", err, h.executeCalls)
		}
	})
}

func TestRetryingDatabaseSafetyBoundariesNeverRetry(t *testing.T) {
	nonRetryable := []struct {
		name string
		err  error
	}{
		{name: "ErrCommitUnknown", err: rhiza.ErrCommitUnknown},
		{name: "ErrCommitUnknown joined with transient text", err: errors.Join(rhiza.ErrCommitUnknown, errors.New("managed runtime has unapplied or unresolved history"))},
		{name: "ErrVoterStateLost", err: rhiza.ErrVoterStateLost},
		{name: "ErrVoterEnrollmentRequired", err: rhiza.ErrVoterEnrollmentRequired},
		{name: "ErrRequestConflict", err: rhiza.ErrRequestConflict},
		{name: "ErrInvalidRequest", err: rhiza.ErrInvalidRequest},
		{name: "ErrReconfigurationDrain", err: quepaxa.ErrReconfigurationDrain},
		{name: "plain ErrNotReady", err: rhiza.ErrNotReady},
		{name: "context.Canceled", err: context.Canceled},
		{name: "context.DeadlineExceeded", err: context.DeadlineExceeded},
	}

	for _, tc := range nonRetryable {
		t.Run(tc.name, func(t *testing.T) {
			h := &retryStubHost{
				executeErrs: []error{tc.err},
				queryErrs:   []error{tc.err},
				kvGetErrs:   []error{tc.err},
				kvCASErrs:   []error{tc.err},
			}
			db := fastRetryingDB(h)

			if _, err := db.Execute(t.Context(), rhiza.ExecuteRequest{RequestID: "no-retry", SQL: "INSERT INTO t VALUES (1)"}); !errors.Is(err, tc.err) || h.executeCalls != 1 {
				t.Fatalf("Execute err=%v calls=%d, want 1 call with %v", err, h.executeCalls, tc.err)
			}
			if !errors.Is(tc.err, context.DeadlineExceeded) {
				if _, err := db.Query(t.Context(), rhiza.QueryRequest{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLinearizable}); !errors.Is(err, tc.err) || h.queryCalls != 1 {
					t.Fatalf("Query err=%v calls=%d, want 1 call with %v", err, h.queryCalls, tc.err)
				}
			}
			if _, err := db.KVGet(t.Context(), rhiza.KVGetRequest{Key: "k", Consistency: rhiza.ConsistencyLinearizable}); !errors.Is(err, tc.err) || h.kvGetCalls != 1 {
				t.Fatalf("KVGet err=%v calls=%d, want 1 call with %v", err, h.kvGetCalls, tc.err)
			}
			if _, err := db.KVCAS(t.Context(), rhiza.KVMutationRequest{RequestID: "no-retry-cas", Key: "k"}); !errors.Is(err, tc.err) || h.kvCASCalls != 1 {
				t.Fatalf("KVCAS err=%v calls=%d, want 1 call with %v", err, h.kvCASCalls, tc.err)
			}
		})
	}

	t.Run("RequestStatus and ResolveExecute never retry", func(t *testing.T) {
		transient := errors.New("internal application has unresolved certified history: target=1")
		h := &retryStubHost{
			statusErrs:  []error{transient},
			recoverErrs: []error{transient},
		}
		db := fastRetryingDB(h)
		if _, err := db.RequestStatus(t.Context(), rhiza.RequestStatusRequest{Kind: rhiza.RequestKindSQL, RequestID: "rs-1"}); err == nil || h.statusCalls != 1 {
			t.Fatalf("RequestStatus err=%v calls=%d, want 1 call", err, h.statusCalls)
		}
		if _, err := db.ResolveExecute(t.Context(), rhiza.ExecuteRequest{RequestID: "re-1", SQL: "SELECT 1"}); err == nil || h.recoverCalls != 1 {
			t.Fatalf("ResolveExecute err=%v calls=%d, want 1 call", err, h.recoverCalls)
		}
	})

	t.Run("Local Query and KVGet never retry", func(t *testing.T) {
		transient := errors.New("internal application has unresolved certified history: target=1")
		h := &retryStubHost{
			queryErrs: []error{transient},
			kvGetErrs: []error{transient},
		}
		db := fastRetryingDB(h)
		if _, err := db.Query(t.Context(), rhiza.QueryRequest{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLocal}); err == nil || h.queryCalls != 1 {
			t.Fatalf("local Query err=%v calls=%d, want 1 call", err, h.queryCalls)
		}
		if _, err := db.KVGet(t.Context(), rhiza.KVGetRequest{Key: "k", Consistency: rhiza.ConsistencyLocal}); err == nil || h.kvGetCalls != 1 {
			t.Fatalf("local KVGet err=%v calls=%d, want 1 call", err, h.kvGetCalls)
		}
	})

	t.Run("Canceled context skips retry", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		h := &retryStubHost{
			executeErrs: []error{errors.New("internal application has unresolved certified history: target=1")},
		}
		db := fastRetryingDB(h)
		if _, err := db.Execute(ctx, rhiza.ExecuteRequest{RequestID: "canceled", SQL: "INSERT INTO t VALUES (1)"}); err == nil || h.executeCalls != 1 {
			t.Fatalf("canceled Execute err=%v calls=%d, want 1 call", err, h.executeCalls)
		}
	})
}

func TestRetryingDatabaseRetriesLiveLinearizableQueryDeadline(t *testing.T) {
	t.Run("identical request and successful snapshot only", func(t *testing.T) {
		h := &retryStubHost{queryErrs: []error{errors.Join(context.DeadlineExceeded)}, queryResponses: []rhiza.QueryResponse{
			{Rows: [][]any{{int64(999)}}, AppliedSlot: 4}, {Rows: [][]any{{int64(7)}}, AppliedSlot: 8},
		}}
		req := rhiza.QueryRequest{SQL: "SELECT value FROM fixture WHERE id=?", Args: []any{int64(7)}, Consistency: rhiza.ConsistencyLinearizable}
		ctx := t.Context()
		resp, err := fastRetryingDB(h).Query(ctx, req)
		if err != nil || !reflect.DeepEqual(resp.Rows, [][]any{{int64(7)}}) || resp.AppliedSlot != 8 || h.queryCalls != 2 {
			t.Fatalf("resp=%+v err=%v calls=%d", resp, err, h.queryCalls)
		}
		for i := range h.queryReqs {
			if !reflect.DeepEqual(h.queryReqs[i], req) || h.queryContexts[i] != ctx {
				t.Fatalf("attempt %d changed request or caller", i)
			}
		}
	})
	t.Run("two deadlines exhaust allowance", func(t *testing.T) {
		h := &retryStubHost{queryErrs: []error{context.DeadlineExceeded, context.DeadlineExceeded, nil}}
		_, err := fastRetryingDB(h).Query(t.Context(), rhiza.QueryRequest{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLinearizable})
		if !errors.Is(err, context.DeadlineExceeded) || h.queryCalls != 2 {
			t.Fatalf("err=%v calls=%d", err, h.queryCalls)
		}
	})
	t.Run("cancellation racing backoff wakeup prevents reissue", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		h := &retryStubHost{queryErrs: []error{context.DeadlineExceeded, nil}}
		db := fastRetryingDB(h)
		db.sleep = func(context.Context, time.Duration) error { cancel(); return nil }
		_, err := db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLinearizable})
		if !errors.Is(err, context.Canceled) || h.queryCalls != 1 {
			t.Fatalf("err=%v calls=%d", err, h.queryCalls)
		}
	})
	t.Run("caller expiration during backoff prevents reissue", func(t *testing.T) {
		ctx := newExpiringRetryContext()
		h := &retryStubHost{queryErrs: []error{context.DeadlineExceeded, nil}}
		db := fastRetryingDB(h)
		db.sleep = func(context.Context, time.Duration) error { ctx.expire(); return nil }
		_, err := db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLinearizable})
		if !errors.Is(err, context.DeadlineExceeded) || h.queryCalls != 1 {
			t.Fatalf("err=%v calls=%d", err, h.queryCalls)
		}
	})
}

type deadlineIsOnly struct{}

func (deadlineIsOnly) Error() string        { return "context deadline exceeded" }
func (deadlineIsOnly) Is(target error) bool { return target == context.DeadlineExceeded }

func TestRetryingDatabaseQueryDeadlineSafetyBoundariesNeverRetry(t *testing.T) {
	hardErrors := []error{
		context.Canceled, rhiza.ErrCommitUnknown, rhiza.ErrVoterStateLost,
		rhiza.ErrVoterEnrollmentRequired, rhiza.ErrRequestConflict, rhiza.ErrInvalidRequest,
		quepaxa.ErrReconfigurationDrain, rhiza.ErrNotReady, rhiza.ErrQuorumUnavailable,
		rhiza.ErrDurabilityUnavailable, sql.ErrConnDone, errors.New("unclassified WAL failure"),
		&network.CommitUnknownError{RequestID: "original", Slot: 7, Cause: context.DeadlineExceeded},
	}
	for _, hardErr := range hardErrors {
		for order := 0; order < 2; order++ {
			t.Run(fmt.Sprintf("%s/order-%d", hardErr, order), func(t *testing.T) {
				blocked := errors.Join(context.DeadlineExceeded, hardErr)
				if order == 1 {
					blocked = errors.Join(hardErr, fmt.Errorf("nested: %w", errors.Join(context.DeadlineExceeded)))
				}
				h := &retryStubHost{queryErrs: []error{blocked, nil}}
				_, err := fastRetryingDB(h).Query(t.Context(), rhiza.QueryRequest{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLinearizable})
				if err != blocked || h.queryCalls != 1 {
					t.Fatalf("err=%v calls=%d want unchanged error after one call", err, h.queryCalls)
				}
			})
		}
	}
	for _, tc := range []struct {
		name  string
		err   error
		calls int
	}{
		{"nested pure deadline", fmt.Errorf("inspection: %w", errors.Join(context.DeadlineExceeded, fmt.Errorf("health: %w", context.DeadlineExceeded))), 2},
		{"text only", errors.New("context deadline exceeded"), 1},
		{"custom Is only", deadlineIsOnly{}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &retryStubHost{queryErrs: []error{tc.err, nil}}
			_, err := fastRetryingDB(h).Query(t.Context(), rhiza.QueryRequest{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLinearizable})
			if h.queryCalls != tc.calls || (tc.calls == 2 && err != nil) || (tc.calls == 1 && err == nil) {
				t.Fatalf("err=%v calls=%d want=%d", err, h.queryCalls, tc.calls)
			}
		})
	}
	t.Run("nil caller context", func(t *testing.T) {
		h := &retryStubHost{queryErrs: []error{context.DeadlineExceeded, nil}}
		_, err := fastRetryingDB(h).Query(nil, rhiza.QueryRequest{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLinearizable})
		if !errors.Is(err, context.DeadlineExceeded) || h.queryCalls != 1 {
			t.Fatalf("err=%v calls=%d", err, h.queryCalls)
		}
	})
	t.Run("expired caller context", func(t *testing.T) {
		ctx := newExpiringRetryContext()
		ctx.expire()
		h := &retryStubHost{queryErrs: []error{context.DeadlineExceeded, nil}}
		_, err := fastRetryingDB(h).Query(ctx, rhiza.QueryRequest{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLinearizable})
		if !errors.Is(err, context.DeadlineExceeded) || h.queryCalls != 1 {
			t.Fatalf("err=%v calls=%d", err, h.queryCalls)
		}
	})
}

func TestRetryingDatabaseQueryDeadlineSharesAttemptBudget(t *testing.T) {
	admission := errors.New("internal application has unresolved certified history")
	for _, tc := range []struct {
		name       string
		errs       []error
		max, calls int
	}{
		{"interleaved admission does not reset deadline allowance", []error{admission, context.DeadlineExceeded, admission, context.DeadlineExceeded, nil}, 6, 4},
		{"deadline shares total cap", []error{admission, context.DeadlineExceeded, nil}, 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &retryStubHost{queryErrs: tc.errs}
			db := fastRetryingDB(h)
			db.maxAttempts = tc.max
			_, err := db.Query(t.Context(), rhiza.QueryRequest{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLinearizable})
			if !errors.Is(err, context.DeadlineExceeded) || h.queryCalls != tc.calls {
				t.Fatalf("err=%v calls=%d want=%d", err, h.queryCalls, tc.calls)
			}
		})
	}
}

func TestRetryingDatabaseJoinedDeadlineOperationIsolation(t *testing.T) {
	deadline := errors.Join(context.DeadlineExceeded)
	h := &retryStubHost{executeErrs: []error{deadline}, kvCASErrs: []error{deadline}, kvGetErrs: []error{deadline}, statusErrs: []error{deadline}, recoverErrs: []error{deadline}}
	db := fastRetryingDB(h)
	ctx := t.Context()
	db.Execute(ctx, rhiza.ExecuteRequest{RequestID: "deadline-write", SQL: "INSERT INTO t VALUES (1)"})
	db.KVCAS(ctx, rhiza.KVMutationRequest{RequestID: "deadline-cas", Key: "key"})
	db.KVGet(ctx, rhiza.KVGetRequest{Key: "key", Consistency: rhiza.ConsistencyLinearizable})
	db.RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: rhiza.RequestKindSQL, RequestID: "deadline-status"})
	db.ResolveExecute(ctx, rhiza.ExecuteRequest{RequestID: "deadline-recover", SQL: "SELECT 1"})
	if h.executeCalls != 1 || h.kvCASCalls != 1 || h.kvGetCalls != 1 || h.statusCalls != 1 || h.recoverCalls != 1 {
		t.Fatalf("deadline retried outside Query: %+v", h)
	}
	for _, consistency := range []string{"", rhiza.ConsistencyLocal} {
		t.Run("query/"+consistency, func(t *testing.T) {
			q := &retryStubHost{queryErrs: []error{deadline, nil}}
			_, err := fastRetryingDB(q).Query(ctx, rhiza.QueryRequest{SQL: "SELECT 1", Consistency: consistency})
			if !errors.Is(err, context.DeadlineExceeded) || q.queryCalls != 1 {
				t.Fatalf("err=%v calls=%d", err, q.queryCalls)
			}
		})
	}
}
