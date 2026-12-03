package managedha

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"

	"github.com/mrchypark/goauthy/internal/claims"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/managedsql"
	"github.com/mrchypark/rhiza/pkg/network"
)

type testHost struct {
	mu            sync.Mutex
	request       rhiza.ExecuteRequest
	response      rhiza.ExecuteResponse
	err           error
	executes      int
	executeFn     func(context.Context, rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error)
	query         rhiza.QueryRequest
	queryResponse rhiza.QueryResponse
	kv            rhiza.KVMutationRequest
	operation     string
	casCalls      int
	statusReq     rhiza.RequestStatusRequest
	statusResp    rhiza.RequestStatusResponse
	statusErr     error
	statusCalls   int
	recoverReq    rhiza.RequestStatusRequest
	recoverResp   managedsql.RecoveryResult
	recoverErr    error
	recoverCalls  int
	recoverFn     func(context.Context, rhiza.RequestStatusRequest) (managedsql.RecoveryResult, error)
}

func (h *testHost) Execute(ctx context.Context, req rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	h.mu.Lock()
	h.executes++
	h.request = req
	fn, resp, err := h.executeFn, h.response, h.err
	h.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return resp, err
}
func (h *testHost) Query(_ context.Context, req rhiza.QueryRequest) (rhiza.QueryResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.query = req
	return h.queryResponse, h.err
}
func (h *testHost) KVGet(context.Context, rhiza.KVGetRequest) (rhiza.KVGetResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return rhiza.KVGetResponse{}, h.err
}
func (h *testHost) KVMutate(_ context.Context, operation string, req rhiza.KVMutationRequest) (rhiza.KVMutationResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.casCalls++
	h.operation, h.kv = operation, req
	return rhiza.KVMutationResponse{}, h.err
}
func (h *testHost) RequestStatus(_ context.Context, req rhiza.RequestStatusRequest) (rhiza.RequestStatusResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.statusCalls++
	h.statusReq = req
	if h.statusErr != nil {
		return h.statusResp, h.statusErr
	}
	return h.statusResp, nil
}
func (h *testHost) RecoverRequest(ctx context.Context, req rhiza.RequestStatusRequest) (managedsql.RecoveryResult, error) {
	h.mu.Lock()
	h.recoverCalls++
	h.recoverReq = req
	fn, resp, recoverErr, fallbackErr := h.recoverFn, h.recoverResp, h.recoverErr, h.err
	h.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	if recoverErr != nil {
		return resp, recoverErr
	}
	if resp.SQL != nil || resp.Kind != "" || len(resp.RequestID) != 0 {
		return resp, nil
	}
	return managedsql.RecoveryResult{}, fallbackErr
}

func TestDatabasePreservesSQLAndUnknown(t *testing.T) {
	one := int64(1)
	req := rhiza.ExecuteRequest{RequestID: "one", Statements: []rhiza.SQLStatement{{SQL: "UPDATE t SET x=? WHERE x=? RETURNING x", Args: []any{int64(2), int64(1)}, WantRows: true, ExpectedReturnedRows: &one}}}
	h := &testHost{err: rhiza.ErrCommitUnknown}
	db := &Database{host: h}
	_, err := storage.Execute(t.Context(), db, req)
	if !errors.Is(err, rhiza.ErrCommitUnknown) || h.executes != 1 || !reflect.DeepEqual(h.request, req) {
		t.Fatalf("unknown=%v executions=%d request=%+v", err, h.executes, h.request)
	}
	resolved, err := db.ResolveExecute(t.Context(), req)
	if err != nil || resolved.State != rhiza.ResolveExecuteUnknownOrExpired || resolved.Receipt != nil {
		t.Fatalf("resolution=%+v err=%v", resolved, err)
	}
}

func TestDatabasePassesReceiptsAndCAS(t *testing.T) {
	response := rhiza.ExecuteResponse{MutationReceipt: rhiza.MutationReceipt{Status: rhiza.MutationCommitted, Slot: 7}, Statements: []rhiza.SQLStatementResult{{RowsAffected: 1}}}
	h := &testHost{response: response}
	db := &Database{host: h}
	got, err := storage.Execute(t.Context(), db, rhiza.ExecuteRequest{RequestID: "one", SQL: "UPDATE t SET x=1"})
	if err != nil || !reflect.DeepEqual(got, response) {
		t.Fatalf("response=%+v err=%v", got, err)
	}
	query := rhiza.QueryRequest{SQL: "SELECT x FROM t", Consistency: rhiza.ConsistencyLinearizable}
	if _, err := db.Query(t.Context(), query); err != nil || !reflect.DeepEqual(query, h.query) {
		t.Fatalf("query=%+v err=%v", h.query, err)
	}
	cas := rhiza.KVMutationRequest{RequestID: "cas", Key: "key", Value: []byte("new"), Expected: []byte("old"), ExpectedExists: true, TTLMS: 50}
	h.err = rhiza.ErrCommitUnknown
	_, err = db.KVCAS(t.Context(), cas)
	if !errors.Is(err, rhiza.ErrCommitUnknown) || h.casCalls != 1 || h.operation != "cas" || !reflect.DeepEqual(h.kv, cas) {
		t.Fatalf("cas operation=%q calls=%d req=%+v err=%v", h.operation, h.casCalls, h.kv, err)
	}
}

func TestNewDatabaseRejectsNil(t *testing.T) {
	if _, err := NewDatabase(nil); err == nil {
		t.Fatal("nil host accepted")
	}
}

func TestClaimsReadsThroughManagedDatabase(t *testing.T) {
	h := &testHost{queryResponse: rhiza.QueryResponse{Rows: [][]any{{int64(17)}}}}
	store := claims.NewStore(&Database{host: h})
	revision, err := store.CatalogRevision(t.Context())
	if err != nil || revision != 17 || h.query.Consistency != rhiza.ConsistencyLinearizable {
		t.Fatalf("revision=%d query=%+v err=%v", revision, h.query, err)
	}
}

func TestDatabaseUnsupportedAndRejectedStayFailures(t *testing.T) {
	unsupported := errors.New("mixed managed Host required")
	h := &testHost{err: unsupported}
	db := &Database{host: h}
	if _, err := db.KVGet(t.Context(), rhiza.KVGetRequest{Key: "key"}); !errors.Is(err, unsupported) {
		t.Fatalf("unsupported KV read: %v", err)
	}
	if _, err := db.KVCAS(t.Context(), rhiza.KVMutationRequest{RequestID: "cas", Key: "key"}); !errors.Is(err, unsupported) || h.casCalls != 1 {
		t.Fatalf("unsupported CAS calls=%d err=%v", h.casCalls, err)
	}
	h.err = nil
	h.response = rhiza.ExecuteResponse{MutationReceipt: rhiza.MutationReceipt{Status: rhiza.MutationRejected, ErrorCode: "rejected"}}
	if _, err := storage.Execute(t.Context(), db, rhiza.ExecuteRequest{RequestID: "reject", SQL: "UPDATE t SET x=1"}); err == nil {
		t.Fatal("rejected SQL accepted")
	}
}

func TestNilAndZeroDatabaseMethodsFailClosed(t *testing.T) {
	for _, db := range []*Database{nil, {}} {
		if _, err := db.Execute(t.Context(), rhiza.ExecuteRequest{}); err == nil {
			t.Fatal("Execute accepted missing host")
		}
		if _, err := db.Query(t.Context(), rhiza.QueryRequest{}); err == nil {
			t.Fatal("Query accepted missing host")
		}
		if _, err := db.RequestStatus(t.Context(), rhiza.RequestStatusRequest{}); err == nil {
			t.Fatal("RequestStatus accepted missing host")
		}
		if _, err := db.ResolveExecute(t.Context(), rhiza.ExecuteRequest{}); err == nil {
			t.Fatal("ResolveExecute accepted missing host")
		}
		if _, err := db.KVGet(t.Context(), rhiza.KVGetRequest{}); err == nil {
			t.Fatal("KVGet accepted missing host")
		}
		if _, err := db.KVCAS(t.Context(), rhiza.KVMutationRequest{}); err == nil {
			t.Fatal("KVCAS accepted missing host")
		}
	}
}

func TestCrossHostAdmissionErrorIsNotReclassified(t *testing.T) {
	admissionErr := errors.New("internal application has unresolved certified history: target=10 recorded=10 certified=10 applied=10")
	h := &testHost{err: admissionErr}
	db := &Database{host: h}
	_, err := db.KVCAS(t.Context(), rhiza.KVMutationRequest{RequestID: "cas", Key: "key"})
	if !errors.Is(err, admissionErr) || errors.Is(err, rhiza.ErrCommitUnknown) || errors.Is(err, rhiza.ErrNotReady) || h.casCalls != 1 {
		t.Fatalf("err=%v calls=%d", err, h.casCalls)
	}
}

func TestDatabaseRequestStatusDelegationAndErrors(t *testing.T) {
	cases := []struct {
		name string
		req  rhiza.RequestStatusRequest
		resp rhiza.RequestStatusResponse
		err  error
	}{
		{
			name: "committed",
			req:  rhiza.RequestStatusRequest{Kind: rhiza.RequestKindSQL, RequestID: "req-committed"},
			resp: rhiza.RequestStatusResponse{
				State:   rhiza.RequestStateCommitted,
				Tip:     12,
				Receipt: &rhiza.MutationReceipt{Status: rhiza.MutationCommitted, Slot: 12},
			},
		},
		{
			name: "rejected",
			req:  rhiza.RequestStatusRequest{Kind: rhiza.RequestKindSQL, RequestID: "req-rejected"},
			resp: rhiza.RequestStatusResponse{
				State: rhiza.RequestStateRejected,
				Tip:   13,
				Receipt: &rhiza.MutationReceipt{
					Status:    rhiza.MutationRejected,
					ErrorCode: rhiza.MutationErrorCodePreconditionFailed,
					Slot:      13,
				},
			},
		},
		{
			name: "unknown",
			req:  rhiza.RequestStatusRequest{Kind: rhiza.RequestKindSQL, RequestID: "req-unknown"},
			resp: rhiza.RequestStatusResponse{State: rhiza.RequestStateUnknownOrExpired, Tip: 14},
		},
		{
			name: "not ready",
			req:  rhiza.RequestStatusRequest{Kind: rhiza.RequestKindSQL, RequestID: "req-unready"},
			err:  rhiza.ErrNotReady,
		},
		{
			name: "invalid request",
			req:  rhiza.RequestStatusRequest{Kind: "bad", RequestID: ""},
			err:  rhiza.ErrInvalidRequest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &testHost{statusResp: tc.resp, statusErr: tc.err}
			db := &Database{host: h}
			got, err := db.RequestStatus(t.Context(), tc.req)
			if h.statusCalls != 1 || h.statusReq != tc.req {
				t.Fatalf("statusCalls=%d statusReq=%+v, want %+v", h.statusCalls, h.statusReq, tc.req)
			}
			if tc.err != nil {
				if !errors.Is(err, tc.err) {
					t.Fatalf("err=%v, want %v", err, tc.err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, tc.resp) {
				t.Fatalf("got=%+v err=%v, want %+v", got, err, tc.resp)
			}
		})
	}
}

func TestDatabaseResolveExecuteValidation(t *testing.T) {
	tooLongID := string(make([]byte, 65))
	cases := []struct {
		name string
		req  rhiza.ExecuteRequest
	}{
		{name: "empty request id", req: rhiza.ExecuteRequest{SQL: "SELECT 1"}},
		{name: "overlong request id", req: rhiza.ExecuteRequest{RequestID: tooLongID, SQL: "SELECT 1"}},
		{name: "empty sql", req: rhiza.ExecuteRequest{RequestID: "empty-sql"}},
		{name: "require_one with statements", req: rhiza.ExecuteRequest{RequestID: "req-one", RequireOne: true, Statements: []rhiza.SQLStatement{{SQL: "UPDATE t SET x=1"}}}},
		{name: "unencodable arg", req: rhiza.ExecuteRequest{RequestID: "bad-arg", SQL: "INSERT INTO t VALUES (?)", Args: []any{func() {}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &testHost{}
			db := &Database{host: h}
			if _, err := db.ResolveExecute(t.Context(), tc.req); !errors.Is(err, rhiza.ErrInvalidRequest) {
				t.Fatalf("ResolveExecute err=%v, want ErrInvalidRequest", err)
			}
			if h.recoverCalls != 0 {
				t.Fatalf("recoverCalls=%d, want 0", h.recoverCalls)
			}
			if _, err := db.Execute(t.Context(), tc.req); !errors.Is(err, rhiza.ErrInvalidRequest) {
				t.Fatalf("Execute err=%v, want ErrInvalidRequest", err)
			}
			if h.executes != 0 {
				t.Fatalf("executes=%d, want 0", h.executes)
			}
		})
	}
}

func TestDatabaseResolveExecuteOutcomeMapping(t *testing.T) {
	req := rhiza.ExecuteRequest{RequestID: "resolve-id", SQL: "INSERT INTO t VALUES (1) RETURNING id", WantRows: true}

	t.Run("committed", func(t *testing.T) {
		sqlResp := &rhiza.ExecuteResponse{
			MutationReceipt: rhiza.MutationReceipt{Status: rhiza.MutationCommitted, Slot: 42, RetryThroughSlot: 41},
			Statements:      []rhiza.SQLStatementResult{{RowsAffected: 1, Rows: [][]any{{int64(1)}}}},
		}
		h := &testHost{recoverResp: managedsql.RecoveryResult{Kind: rhiza.RequestKindSQL, RequestID: []byte(req.RequestID), SQL: sqlResp}}
		db := &Database{host: h}
		got, err := db.ResolveExecute(t.Context(), req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if h.recoverCalls != 1 || h.recoverReq != (rhiza.RequestStatusRequest{Kind: rhiza.RequestKindSQL, RequestID: req.RequestID}) {
			t.Fatalf("recoverCalls=%d req=%+v", h.recoverCalls, h.recoverReq)
		}
		if got.State != rhiza.ResolveExecuteRetained || got.Durability != rhiza.ResolveExecuteDurabilityConfirmed || got.Receipt == nil || *got.Receipt != sqlResp.MutationReceipt || !reflect.DeepEqual(got.Statements, sqlResp.Statements) {
			t.Fatalf("resolved=%+v", got)
		}
	})

	t.Run("rejected", func(t *testing.T) {
		sqlResp := &rhiza.ExecuteResponse{
			MutationReceipt: rhiza.MutationReceipt{
				Status:    rhiza.MutationRejected,
				ErrorCode: rhiza.MutationErrorCodePreconditionFailed,
				Slot:      43,
			},
		}
		h := &testHost{recoverResp: managedsql.RecoveryResult{Kind: rhiza.RequestKindSQL, RequestID: []byte(req.RequestID), SQL: sqlResp}}
		db := &Database{host: h}
		got, err := db.ResolveExecute(t.Context(), req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.State != rhiza.ResolveExecuteRetained || got.Durability != rhiza.ResolveExecuteDurabilityConfirmed || got.Receipt == nil || *got.Receipt != sqlResp.MutationReceipt || len(got.Statements) != 0 {
			t.Fatalf("resolved=%+v", got)
		}
	})

	t.Run("unknown via pure ErrCommitUnknown", func(t *testing.T) {
		h := &testHost{recoverErr: rhiza.ErrCommitUnknown}
		db := &Database{host: h}
		got, err := db.ResolveExecute(t.Context(), req)
		if err != nil || got.State != rhiza.ResolveExecuteUnknownOrExpired || got.Durability != rhiza.ResolveExecuteDurabilityUnknown || got.Receipt != nil {
			t.Fatalf("got=%+v err=%v", got, err)
		}
	})

	for _, tc := range []struct {
		name string
		err  error
	}{
		{
			name: "unknown via CommitUnknownError nil cause",
			err:  &network.CommitUnknownError{RequestID: req.RequestID, Cause: nil},
		},
		{
			name: "unknown via CommitUnknownError clean unknown_or_expired cause",
			err: &network.CommitUnknownError{
				RequestID: req.RequestID,
				Cause:     errors.Join(errors.New("request original is unknown or expired"), nil),
			},
		},
		{
			name: "unknown via nested CommitUnknownError clean unknown_or_expired cause",
			err: &network.CommitUnknownError{
				RequestID: req.RequestID,
				Cause: &network.CommitUnknownError{
					RequestID: req.RequestID,
					Cause:     errors.Join(errors.New("request original is unknown or expired"), nil),
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &testHost{recoverErr: tc.err}
			db := &Database{host: h}
			got, err := db.ResolveExecute(t.Context(), req)
			if err != nil || got.State != rhiza.ResolveExecuteUnknownOrExpired || got.Durability != rhiza.ResolveExecuteDurabilityUnknown || got.Receipt != nil {
				t.Fatalf("got=%+v err=%v", got, err)
			}
		})
	}

	t.Run("unknown via nil SQL result", func(t *testing.T) {
		h := &testHost{recoverResp: managedsql.RecoveryResult{Kind: rhiza.RequestKindSQL, RequestID: []byte(req.RequestID)}}
		db := &Database{host: h}
		got, err := db.ResolveExecute(t.Context(), req)
		if err != nil || got.State != rhiza.ResolveExecuteUnknownOrExpired || got.Durability != rhiza.ResolveExecuteDurabilityUnknown || got.Receipt != nil {
			t.Fatalf("got=%+v err=%v", got, err)
		}
	})

	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "durability unavailable", err: errors.Join(rhiza.ErrCommitUnknown, rhiza.ErrDurabilityUnavailable)},
		{name: "not ready", err: errors.Join(rhiza.ErrCommitUnknown, rhiza.ErrNotReady)},
		{name: "quorum unavailable", err: errors.Join(rhiza.ErrCommitUnknown, rhiza.ErrQuorumUnavailable)},
		{name: "overloaded", err: errors.Join(rhiza.ErrCommitUnknown, rhiza.ErrOverloaded)},
		{name: "voter state lost", err: errors.Join(rhiza.ErrCommitUnknown, rhiza.ErrVoterStateLost)},
		{name: "voter enrollment required", err: errors.Join(rhiza.ErrCommitUnknown, rhiza.ErrVoterEnrollmentRequired)},
		{name: "sql conn done", err: errors.Join(rhiza.ErrCommitUnknown, sql.ErrConnDone)},
		{name: "deadline exceeded", err: errors.Join(rhiza.ErrCommitUnknown, context.DeadlineExceeded)},
		{name: "canceled", err: errors.Join(rhiza.ErrCommitUnknown, context.Canceled)},
		{
			name: "non-sentinel joined with ErrCommitUnknown",
			err:  errors.Join(rhiza.ErrCommitUnknown, errors.New("non-sentinel infrastructure failure")),
		},
		{
			name: "CommitUnknownError internal application is closing",
			err: &network.CommitUnknownError{
				RequestID: req.RequestID,
				Cause:     errors.New("internal application is closing"),
			},
		},
		{
			name: "CommitUnknownError no active voter admission",
			err: &network.CommitUnknownError{
				RequestID: req.RequestID,
				Cause:     errors.New("internal application has no active voter admission"),
			},
		},
		{
			name: "CommitUnknownError unapplied or unresolved history",
			err: &network.CommitUnknownError{
				RequestID: req.RequestID,
				Cause:     errors.New("managed runtime has unapplied or unresolved history"),
			},
		},
		{
			name: "CommitUnknownError retained receipt lacks original",
			err: &network.CommitUnknownError{
				RequestID: req.RequestID,
				Cause:     errors.New("retained receipt lacks original"),
			},
		},
		{
			name: "CommitUnknownError kubernetes HTTP 500 admission error",
			err: &network.CommitUnknownError{
				RequestID: req.RequestID,
				Cause:     errors.New("current consumed initialization binding changed\nload cluster status: kubernetes API returned HTTP 500"),
			},
		},
		{
			name: "CommitUnknownError unknown_or_expired joined with read error",
			err: &network.CommitUnknownError{
				RequestID: req.RequestID,
				Cause:     errors.Join(errors.New("request original is unknown or expired"), errors.New("managed SQL receipt read failed")),
			},
		},
		{
			name: "nested CommitUnknownError non-sentinel cause",
			err: &network.CommitUnknownError{
				RequestID: req.RequestID,
				Cause: &network.CommitUnknownError{
					RequestID: req.RequestID,
					Cause:     errors.New("internal application binding unavailable"),
				},
			},
		},
		{
			name: "CommitUnknownError non-zero slot with nil cause",
			err:  &network.CommitUnknownError{RequestID: req.RequestID, Slot: 5, Cause: nil},
		},
		{
			name: "wrapped CommitUnknownError with extra failure context",
			err:  fmt.Errorf("admission check failed: %w", &network.CommitUnknownError{RequestID: req.RequestID}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &testHost{recoverErr: tc.err}
			db := &Database{host: h}
			got, err := db.ResolveExecute(t.Context(), req)
			if !errors.Is(err, tc.err) || !errors.Is(err, rhiza.ErrCommitUnknown) {
				t.Fatalf("err=%v, want %v", err, tc.err)
			}
			if got.State != rhiza.ResolveExecuteUnknownOrExpired || got.Durability != rhiza.ResolveExecuteDurabilityUnknown || got.Receipt != nil {
				t.Fatalf("got=%+v", got)
			}
		})
	}

	t.Run("canceled context with pure ErrCommitUnknown", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		h := &testHost{recoverErr: rhiza.ErrCommitUnknown}
		db := &Database{host: h}
		got, err := db.ResolveExecute(ctx, req)
		if !errors.Is(err, rhiza.ErrCommitUnknown) {
			t.Fatalf("err=%v, want ErrCommitUnknown", err)
		}
		if got.State != rhiza.ResolveExecuteUnknownOrExpired || got.Durability != rhiza.ResolveExecuteDurabilityUnknown || got.Receipt != nil {
			t.Fatalf("got=%+v", got)
		}
	})

	t.Run("non-CommitUnknown error", func(t *testing.T) {
		hostErr := errors.New("internal-request managed Host required")
		h := &testHost{recoverErr: hostErr}
		db := &Database{host: h}
		got, err := db.ResolveExecute(t.Context(), req)
		if !errors.Is(err, hostErr) || !reflect.DeepEqual(got, rhiza.ResolveExecuteResult{}) {
			t.Fatalf("got=%+v err=%v", got, err)
		}
	})

	t.Run("error checked before non-nil SQL", func(t *testing.T) {
		h := &testHost{
			recoverResp: managedsql.RecoveryResult{
				Kind:      rhiza.RequestKindSQL,
				RequestID: []byte(req.RequestID),
				SQL: &rhiza.ExecuteResponse{
					MutationReceipt: rhiza.MutationReceipt{Status: rhiza.MutationCommitted, Slot: 77},
				},
			},
			recoverErr: errors.Join(rhiza.ErrCommitUnknown, rhiza.ErrNotReady),
		}
		db := &Database{host: h}
		got, err := db.ResolveExecute(t.Context(), req)
		if !errors.Is(err, rhiza.ErrNotReady) || got.State != rhiza.ResolveExecuteUnknownOrExpired || got.Durability != rhiza.ResolveExecuteDurabilityUnknown || got.Receipt != nil {
			t.Fatalf("partial SQL leaked despite error: got=%+v err=%v", got, err)
		}
	})

	for _, tc := range []struct {
		name    string
		receipt rhiza.MutationReceipt
	}{
		{
			name:    "corrupt SQL receipt zero slot",
			receipt: rhiza.MutationReceipt{Status: rhiza.MutationCommitted, Slot: 0},
		},
		{
			name:    "corrupt SQL receipt empty status",
			receipt: rhiza.MutationReceipt{Status: "", Slot: 12},
		},
		{
			name:    "corrupt SQL receipt unknown status",
			receipt: rhiza.MutationReceipt{Status: "pending", Slot: 12},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &testHost{
				recoverResp: managedsql.RecoveryResult{
					Kind:      rhiza.RequestKindSQL,
					RequestID: []byte(req.RequestID),
					SQL:       &rhiza.ExecuteResponse{MutationReceipt: tc.receipt},
				},
			}
			db := &Database{host: h}
			got, err := db.ResolveExecute(t.Context(), req)
			if err == nil || !errors.Is(err, rhiza.ErrCommitUnknown) || got.State != rhiza.ResolveExecuteUnknownOrExpired || got.Durability != rhiza.ResolveExecuteDurabilityUnknown || got.Receipt != nil {
				t.Fatalf("corrupt recovery did not fail closed: got=%+v err=%v", got, err)
			}
			// Corrupt recovery must not retain a fingerprint for the failed result.
			altReq := rhiza.ExecuteRequest{RequestID: req.RequestID, SQL: "SELECT 2"}
			h.recoverResp = managedsql.RecoveryResult{Kind: rhiza.RequestKindSQL, RequestID: []byte(req.RequestID)}
			if _, altErr := db.ResolveExecute(t.Context(), altReq); altErr != nil {
				t.Fatalf("corrupt recovery poisoned fingerprint cache: %v", altErr)
			}
		})
	}
}

func TestDatabaseFingerprintTrackingAndConflictHandling(t *testing.T) {
	t.Run("conflict matrix and byte slice isolation", func(t *testing.T) {
		one := int64(1)
		payloadBytes := []byte{0x01, 0x02, 0x03}
		stmtBytes := []byte("blob-data")
		reqA := rhiza.ExecuteRequest{
			RequestID:  "req-conflict",
			SQL:        "INSERT INTO t VALUES (?, ?)",
			Args:       []any{payloadBytes, "text"},
			WantRows:   true,
			RequireOne: false,
		}
		h := &testHost{
			err: rhiza.ErrCommitUnknown,
			recoverResp: managedsql.RecoveryResult{
				Kind:      rhiza.RequestKindSQL,
				RequestID: []byte(reqA.RequestID),
				SQL: &rhiza.ExecuteResponse{
					MutationReceipt: rhiza.MutationReceipt{Status: rhiza.MutationCommitted, Slot: 11},
				},
			},
		}
		db := &Database{host: h}
		if _, err := db.Execute(t.Context(), reqA); !errors.Is(err, rhiza.ErrCommitUnknown) {
			t.Fatalf("Execute err=%v", err)
		}
		// Mutating caller's byte slice after Execute must not corrupt tracked fingerprint.
		payloadBytes[0] = 0xff
		reqASameContent := rhiza.ExecuteRequest{
			RequestID: "req-conflict",
			SQL:       "INSERT INTO t VALUES (?, ?)",
			Args:      []any{[]byte{0x01, 0x02, 0x03}, "text"},
			WantRows:  true,
		}
		resolved, err := db.ResolveExecute(t.Context(), reqASameContent)
		if err != nil || resolved.State != rhiza.ResolveExecuteRetained {
			t.Fatalf("same payload ResolveExecute got=%+v err=%v", resolved, err)
		}

		// Statement-level byte slice non-mutation check.
		stmtReq := rhiza.ExecuteRequest{
			RequestID: "req-stmt-bytes",
			Statements: []rhiza.SQLStatement{
				{SQL: "INSERT INTO t VALUES (?)", Args: []any{stmtBytes}, ExpectedRowsAffected: &one},
			},
		}
		if _, err := db.Execute(t.Context(), stmtReq); !errors.Is(err, rhiza.ErrCommitUnknown) {
			t.Fatalf("Execute stmtReq err=%v", err)
		}
		stmtBytes[0] = 'X'
		stmtReqSame := rhiza.ExecuteRequest{
			RequestID: "req-stmt-bytes",
			Statements: []rhiza.SQLStatement{
				{SQL: "INSERT INTO t VALUES (?)", Args: []any{[]byte("blob-data")}, ExpectedRowsAffected: &one},
			},
		}
		if _, err := db.ResolveExecute(t.Context(), stmtReqSame); err != nil {
			t.Fatalf("stmtReqSame ResolveExecute err=%v", err)
		}

		conflicts := []struct {
			name string
			req  rhiza.ExecuteRequest
		}{
			{
				name: "changed SQL",
				req:  rhiza.ExecuteRequest{RequestID: "req-conflict", SQL: "DELETE FROM t", Args: []any{[]byte{0x01, 0x02, 0x03}, "text"}, WantRows: true},
			},
			{
				name: "changed args",
				req:  rhiza.ExecuteRequest{RequestID: "req-conflict", SQL: "INSERT INTO t VALUES (?, ?)", Args: []any{[]byte{0x01, 0x02, 0x04}, "text"}, WantRows: true},
			},
			{
				name: "bytes vs string",
				req:  rhiza.ExecuteRequest{RequestID: "req-conflict", SQL: "INSERT INTO t VALUES (?, ?)", Args: []any{string([]byte{0x01, 0x02, 0x03}), "text"}, WantRows: true},
			},
			{
				name: "changed WantRows",
				req:  rhiza.ExecuteRequest{RequestID: "req-conflict", SQL: "INSERT INTO t VALUES (?, ?)", Args: []any{[]byte{0x01, 0x02, 0x03}, "text"}, WantRows: false},
			},
			{
				name: "changed RequireOne",
				req:  rhiza.ExecuteRequest{RequestID: "req-conflict", SQL: "INSERT INTO t VALUES (?, ?)", Args: []any{[]byte{0x01, 0x02, 0x03}, "text"}, WantRows: true, RequireOne: true},
			},
			{
				name: "changed statements",
				req:  rhiza.ExecuteRequest{RequestID: "req-stmt-bytes", Statements: []rhiza.SQLStatement{{SQL: "INSERT INTO t VALUES (?)", Args: []any{[]byte("blob-data")}}}},
			},
		}
		beforeExecutes := h.executes
		beforeRecovers := h.recoverCalls
		for _, tc := range conflicts {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := db.ResolveExecute(t.Context(), tc.req); !errors.Is(err, rhiza.ErrRequestConflict) {
					t.Fatalf("ResolveExecute(%s) err=%v, want ErrRequestConflict", tc.name, err)
				}
				if _, err := db.Execute(t.Context(), tc.req); !errors.Is(err, rhiza.ErrRequestConflict) {
					t.Fatalf("Execute(%s) err=%v, want ErrRequestConflict", tc.name, err)
				}
			})
		}
		if h.executes != beforeExecutes || h.recoverCalls != beforeRecovers {
			t.Fatalf("conflict reached host: executes %d->%d recovers %d->%d", beforeExecutes, h.executes, beforeRecovers, h.recoverCalls)
		}
	})

	t.Run("rollback pre-submit error and preserve retained entry", func(t *testing.T) {
		h := &testHost{err: rhiza.ErrNotReady}
		db := &Database{host: h}
		req1 := rhiza.ExecuteRequest{RequestID: "rollback-id", SQL: "INSERT INTO t VALUES (1)"}
		if _, err := db.Execute(t.Context(), req1); !errors.Is(err, rhiza.ErrNotReady) {
			t.Fatalf("first Execute err=%v", err)
		}
		// Pre-submit error must roll back tentative fingerprint.
		req2 := rhiza.ExecuteRequest{RequestID: "rollback-id", SQL: "INSERT INTO t VALUES (2)"}
		h.err = rhiza.ErrCommitUnknown
		if _, err := db.Execute(t.Context(), req2); !errors.Is(err, rhiza.ErrCommitUnknown) {
			t.Fatalf("second Execute after rollback err=%v", err)
		}
		// Subsequent ErrNotReady with matching payload must NOT clear retained req2 fingerprint.
		h.err = rhiza.ErrNotReady
		if _, err := db.Execute(t.Context(), req2); !errors.Is(err, rhiza.ErrNotReady) {
			t.Fatalf("retry Execute err=%v", err)
		}
		if _, err := db.ResolveExecute(t.Context(), req1); !errors.Is(err, rhiza.ErrRequestConflict) {
			t.Fatalf("expected conflict against retained req2, got err=%v", err)
		}
	})

	t.Run("ResolveExecute caches uncached retained fingerprint", func(t *testing.T) {
		reqA := rhiza.ExecuteRequest{RequestID: "uncached-id", SQL: "INSERT INTO t VALUES (1)"}
		reqB := rhiza.ExecuteRequest{RequestID: "uncached-id", SQL: "INSERT INTO t VALUES (2)"}
		h := &testHost{
			recoverResp: managedsql.RecoveryResult{
				Kind:      rhiza.RequestKindSQL,
				RequestID: []byte(reqA.RequestID),
				SQL: &rhiza.ExecuteResponse{
					MutationReceipt: rhiza.MutationReceipt{Status: rhiza.MutationCommitted, Slot: 5},
				},
			},
		}
		db := &Database{host: h}
		if _, err := db.ResolveExecute(t.Context(), reqA); err != nil {
			t.Fatalf("ResolveExecute(reqA) err=%v", err)
		}
		if _, err := db.ResolveExecute(t.Context(), reqB); !errors.Is(err, rhiza.ErrRequestConflict) {
			t.Fatalf("ResolveExecute(reqB) err=%v, want ErrRequestConflict", err)
		}
		if h.recoverCalls != 1 {
			t.Fatalf("recoverCalls=%d, want 1", h.recoverCalls)
		}
	})

	t.Run("bounded FIFO eviction", func(t *testing.T) {
		h := &testHost{
			response: rhiza.ExecuteResponse{MutationReceipt: rhiza.MutationReceipt{Status: rhiza.MutationCommitted, Slot: 1}},
		}
		db := &Database{host: h, maxFingerprints: 2}
		req1 := rhiza.ExecuteRequest{RequestID: "evict-1", SQL: "INSERT INTO t VALUES (1)"}
		req2 := rhiza.ExecuteRequest{RequestID: "evict-2", SQL: "INSERT INTO t VALUES (2)"}
		req3 := rhiza.ExecuteRequest{RequestID: "evict-3", SQL: "INSERT INTO t VALUES (3)"}

		if _, err := db.Execute(t.Context(), req1); err != nil {
			t.Fatal(err)
		}
		// Repeated identical ID must not trigger premature eviction.
		if _, err := db.Execute(t.Context(), req1); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Execute(t.Context(), req2); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Execute(t.Context(), req3); err != nil {
			t.Fatal(err)
		}

		// req1 should have been evicted; req2 and req3 remain tracked.
		req1Alt := rhiza.ExecuteRequest{RequestID: "evict-1", SQL: "INSERT INTO t VALUES (10)"}
		if _, err := db.Execute(t.Context(), req1Alt); err != nil {
			t.Fatalf("evicted ID unexpectedly conflicted: %v", err)
		}
		req3Alt := rhiza.ExecuteRequest{RequestID: "evict-3", SQL: "INSERT INTO t VALUES (30)"}
		if _, err := db.Execute(t.Context(), req3Alt); !errors.Is(err, rhiza.ErrRequestConflict) {
			t.Fatalf("retained req3 did not conflict: %v", err)
		}
	})

	t.Run("concurrent Execute and ResolveExecute race", func(t *testing.T) {
		h := &testHost{
			executeFn: func(_ context.Context, req rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
				return rhiza.ExecuteResponse{MutationReceipt: rhiza.MutationReceipt{Status: rhiza.MutationCommitted, Slot: 1}}, rhiza.ErrCommitUnknown
			},
			recoverFn: func(_ context.Context, req rhiza.RequestStatusRequest) (managedsql.RecoveryResult, error) {
				return managedsql.RecoveryResult{
					Kind:      rhiza.RequestKindSQL,
					RequestID: []byte(req.RequestID),
					SQL: &rhiza.ExecuteResponse{
						MutationReceipt: rhiza.MutationReceipt{Status: rhiza.MutationCommitted, Slot: 1},
					},
				}, nil
			},
		}
		db := &Database{host: h, maxFingerprints: 8}
		const workers = 12
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range workers {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				id := fmt.Sprintf("race-%d", i%4)
				req := rhiza.ExecuteRequest{RequestID: id, SQL: "INSERT INTO t VALUES (?)", Args: []any{int64(i % 2)}}
				_, _ = db.Execute(t.Context(), req)
				_, _ = db.ResolveExecute(t.Context(), req)
			}(i)
		}
		close(start)
		wg.Wait()
	})
}
