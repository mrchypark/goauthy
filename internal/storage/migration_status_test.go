package storage

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mrchypark/rhiza"
)

type noStatusDatabase struct{}

func (noStatusDatabase) Execute(context.Context, rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	return rhiza.ExecuteResponse{}, rhiza.ErrCommitUnknown
}
func (noStatusDatabase) ResolveExecute(context.Context, rhiza.ExecuteRequest) (rhiza.ResolveExecuteResult, error) {
	return rhiza.ResolveExecuteResult{State: rhiza.ResolveExecuteUnknownOrExpired}, nil
}
func (noStatusDatabase) Query(context.Context, rhiza.QueryRequest) (rhiza.QueryResponse, error) {
	panic("unknown migration must not inspect an unverified result")
}

type statusStubDatabase struct {
	executeErr error
	statusReq  rhiza.RequestStatusRequest
	statusResp rhiza.RequestStatusResponse
	statusErr  error
	queryResp  rhiza.QueryResponse
	queryErr   error
	queryCalls int
}

func (db *statusStubDatabase) Execute(context.Context, rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	if db.executeErr != nil {
		return rhiza.ExecuteResponse{}, db.executeErr
	}
	return rhiza.ExecuteResponse{}, rhiza.ErrCommitUnknown
}

func (db *statusStubDatabase) ResolveExecute(context.Context, rhiza.ExecuteRequest) (rhiza.ResolveExecuteResult, error) {
	return rhiza.ResolveExecuteResult{State: rhiza.ResolveExecuteUnknownOrExpired}, nil
}

func (db *statusStubDatabase) Query(context.Context, rhiza.QueryRequest) (rhiza.QueryResponse, error) {
	db.queryCalls++
	return db.queryResp, db.queryErr
}

func (db *statusStubDatabase) RequestStatus(_ context.Context, req rhiza.RequestStatusRequest) (rhiza.RequestStatusResponse, error) {
	db.statusReq = req
	return db.statusResp, db.statusErr
}

type unknownExecuteWrapper struct {
	*rhiza.DB
}

func (db unknownExecuteWrapper) Execute(context.Context, rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	return rhiza.ExecuteResponse{}, rhiza.ErrCommitUnknown
}

func TestMigrationUnknownWithoutStatusFailsClosed(t *testing.T) {
	for _, migrate := range []func(context.Context, Database, rhiza.ExecuteRequest) error{executeSchemaV49Safely, executeSchemaV52Safely} {
		err := migrate(t.Context(), noStatusDatabase{}, rhiza.ExecuteRequest{RequestID: "unknown", SQL: "SELECT 1"})
		if !errors.Is(err, rhiza.ErrCommitUnknown) {
			t.Fatalf("unknown migration returned %v", err)
		}
	}
}

func TestMigrationRequestStatusNilAndTypedNilFailClosed(t *testing.T) {
	var rdb *rhiza.DB
	var stub *statusStubDatabase
	cases := []struct {
		name string
		db   Database
	}{
		{name: "untyped nil", db: nil},
		{name: "typed nil rhiza DB", db: rdb},
		{name: "typed nil status stub", db: stub},
		{name: "unsupported database", db: noStatusDatabase{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := migrationRequestStatus(t.Context(), tc.db, "req-1")
			if err == nil || !strings.Contains(err.Error(), "migration request status is unavailable") {
				t.Fatalf("migrationRequestStatus(%s) err=%v, want unavailable error", tc.name, err)
			}
		})
	}
}

func TestMigrationSafeExecutionWithRequestStatusReader(t *testing.T) {
	migrations := []struct {
		name string
		fn   func(context.Context, Database, rhiza.ExecuteRequest) error
		req  rhiza.ExecuteRequest
	}{
		{name: "v49", fn: executeSchemaV49Safely, req: rhiza.ExecuteRequest{RequestID: "mig-v49", SQL: "SELECT 1"}},
		{name: "v52", fn: executeSchemaV52Safely, req: rhiza.ExecuteRequest{RequestID: "mig-v52", SQL: "SELECT 1"}},
	}

	statusErr := errors.New("status unavailable")

	for _, mig := range migrations {
		t.Run(mig.name, func(t *testing.T) {
			t.Run("committed with receipt", func(t *testing.T) {
				db := &statusStubDatabase{
					statusResp: rhiza.RequestStatusResponse{
						State:   rhiza.RequestStateCommitted,
						Receipt: &rhiza.MutationReceipt{Status: rhiza.MutationCommitted, Slot: 9},
					},
				}
				if err := mig.fn(t.Context(), db, mig.req); err != nil {
					t.Fatalf("committed status returned %v", err)
				}
				wantReq := rhiza.RequestStatusRequest{Kind: rhiza.RequestKindSQL, RequestID: mig.req.RequestID}
				if db.statusReq != wantReq {
					t.Fatalf("status request=%+v, want %+v", db.statusReq, wantReq)
				}
				if db.queryCalls != 0 {
					t.Fatalf("queryCalls=%d, want 0", db.queryCalls)
				}
			})

			t.Run("committed without receipt", func(t *testing.T) {
				db := &statusStubDatabase{
					statusResp: rhiza.RequestStatusResponse{State: rhiza.RequestStateCommitted},
				}
				err := mig.fn(t.Context(), db, mig.req)
				if !errors.Is(err, rhiza.ErrCommitUnknown) || !strings.Contains(err.Error(), "without receipt") {
					t.Fatalf("committed without receipt err=%v", err)
				}
				if db.queryCalls != 0 {
					t.Fatalf("queryCalls=%d, want 0", db.queryCalls)
				}
			})

			t.Run("rejected with receipt", func(t *testing.T) {
				db := &statusStubDatabase{
					statusResp: rhiza.RequestStatusResponse{
						State: rhiza.RequestStateRejected,
						Receipt: &rhiza.MutationReceipt{
							Status:    rhiza.MutationRejected,
							ErrorCode: rhiza.MutationErrorCodePreconditionFailed,
							Slot:      10,
						},
					},
				}
				err := mig.fn(t.Context(), db, mig.req)
				if err == nil || errors.Is(err, rhiza.ErrCommitUnknown) || !strings.Contains(err.Error(), "status=rejected") {
					t.Fatalf("rejected status err=%v", err)
				}
				if db.queryCalls != 0 {
					t.Fatalf("queryCalls=%d, want 0", db.queryCalls)
				}
			})

			for _, flags := range [][]int64{{0, 0}, {1, 0}, {0, 1}} {
				t.Run("unknown with unapplied schema", func(t *testing.T) {
					db := &statusStubDatabase{
						statusResp: rhiza.RequestStatusResponse{State: rhiza.RequestStateUnknownOrExpired},
						queryResp:  rhiza.QueryResponse{Rows: [][]any{{flags[0], flags[1]}}},
					}
					err := mig.fn(t.Context(), db, mig.req)
					if !errors.Is(err, rhiza.ErrCommitUnknown) {
						t.Fatalf("unknown unapplied(%v) err=%v", flags, err)
					}
					if db.queryCalls != 1 {
						t.Fatalf("queryCalls=%d, want 1", db.queryCalls)
					}
				})
			}

			t.Run("unknown with applied schema", func(t *testing.T) {
				db := &statusStubDatabase{
					statusResp: rhiza.RequestStatusResponse{State: rhiza.RequestStateUnknownOrExpired},
					queryResp:  rhiza.QueryResponse{Rows: [][]any{{int64(1), int64(1)}}},
				}
				if err := mig.fn(t.Context(), db, mig.req); err != nil {
					t.Fatalf("unknown applied err=%v", err)
				}
				if db.queryCalls != 1 {
					t.Fatalf("queryCalls=%d, want 1", db.queryCalls)
				}
			})

			t.Run("RequestStatus error", func(t *testing.T) {
				db := &statusStubDatabase{statusErr: statusErr}
				err := mig.fn(t.Context(), db, mig.req)
				if !errors.Is(err, rhiza.ErrCommitUnknown) || !errors.Is(err, statusErr) {
					t.Fatalf("status error err=%v", err)
				}
				if db.queryCalls != 0 {
					t.Fatalf("queryCalls=%d, want 0", db.queryCalls)
				}
			})
		})
	}
}

func TestMigrationRequestStatusEmbeddedRhizaDB(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	one := int64(1)

	t.Run("v49", func(t *testing.T) {
		db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "mig-status-v49", DataDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })

		if _, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "seed-v48", Statements: []rhiza.SQLStatement{
			{SQL: `CREATE TABLE goauthy_schema_migrations (version INTEGER PRIMARY KEY) STRICT`},
			{SQL: `INSERT INTO goauthy_schema_migrations (version) VALUES (48)`},
			{SQL: `CREATE TABLE audit_events (
				event_id TEXT PRIMARY KEY NOT NULL CHECK (length(event_id)=43 AND event_id NOT GLOB '*[^A-Za-z0-9_-]*'),
				occurred_at_unix_ms INTEGER NOT NULL CHECK (occurred_at_unix_ms >= 0),
				event_type TEXT NOT NULL CHECK (event_type IN ('api_key.created','api_key.updated','api_key.deleted','api_key.rotated')),
				action TEXT NOT NULL CHECK (action IN ('create','update','delete','rotate')),
				outcome TEXT NOT NULL CHECK (outcome='success'),
				actor_kind TEXT NOT NULL CHECK (actor_kind IN ('browser_admin','api_key')),
				actor_hash TEXT CHECK (actor_hash IS NULL OR (length(actor_hash)=43 AND actor_hash NOT GLOB '*[^A-Za-z0-9_-]*')),
				target_hash TEXT NOT NULL CHECK (length(target_hash)=43 AND target_hash NOT GLOB '*[^A-Za-z0-9_-]*')
			) STRICT`},
		}}); err != nil {
			t.Fatal(err)
		}

		unknownStatus, err := migrationRequestStatus(ctx, db, "v49-unknown")
		if err != nil || unknownStatus.State != rhiza.RequestStateUnknownOrExpired || unknownStatus.Receipt != nil {
			t.Fatalf("unknown status=%+v err=%v", unknownStatus, err)
		}
		wrapper := unknownExecuteWrapper{DB: db}
		if err := executeSchemaV49Safely(ctx, wrapper, schemaV49Request("v49-unknown")); !errors.Is(err, rhiza.ErrCommitUnknown) {
			t.Fatalf("unmigrated unknown v49 err=%v", err)
		}

		rejectReq := rhiza.ExecuteRequest{
			RequestID: "v49-rejected",
			Statements: []rhiza.SQLStatement{
				{SQL: `DELETE FROM goauthy_schema_migrations WHERE version = 999`, ExpectedRowsAffected: &one},
			},
		}
		if _, err := Execute(ctx, db, rejectReq); err == nil {
			t.Fatal("expected precondition failure")
		}
		rejectedStatus, err := migrationRequestStatus(ctx, db, rejectReq.RequestID)
		if err != nil || rejectedStatus.State != rhiza.RequestStateRejected || rejectedStatus.Receipt == nil || rejectedStatus.Receipt.Status != rhiza.MutationRejected {
			t.Fatalf("rejected status=%+v err=%v", rejectedStatus, err)
		}
		if err := executeSchemaV49Safely(ctx, wrapper, rejectReq); err == nil || errors.Is(err, rhiza.ErrCommitUnknown) {
			t.Fatalf("safe v49 rejected err=%v", err)
		}

		commitReq := schemaV49Request("v49-committed")
		if _, err := Execute(ctx, db, commitReq); err != nil {
			t.Fatal(err)
		}
		committedStatus, err := migrationRequestStatus(ctx, db, commitReq.RequestID)
		if err != nil || committedStatus.State != rhiza.RequestStateCommitted || committedStatus.Receipt == nil || committedStatus.Receipt.Status != rhiza.MutationCommitted {
			t.Fatalf("committed status=%+v err=%v", committedStatus, err)
		}
		if err := executeSchemaV49Safely(ctx, wrapper, commitReq); err != nil {
			t.Fatalf("safe v49 committed recovery err=%v", err)
		}
	})

	t.Run("v52", func(t *testing.T) {
		db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "mig-status-v52", DataDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })

		if _, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "seed-v51", Statements: []rhiza.SQLStatement{
			{SQL: `CREATE TABLE goauthy_schema_migrations (version INTEGER PRIMARY KEY) STRICT`},
			{SQL: `INSERT INTO goauthy_schema_migrations (version) VALUES (51)`},
			{SQL: `CREATE TABLE audit_events (event_id TEXT PRIMARY KEY NOT NULL, sequence INTEGER NOT NULL UNIQUE, occurred_at_unix_ms INTEGER NOT NULL, event_type TEXT NOT NULL, action TEXT NOT NULL, outcome TEXT NOT NULL, actor_kind TEXT NOT NULL, actor_hash TEXT, target_hash TEXT NOT NULL) STRICT`},
		}}); err != nil {
			t.Fatal(err)
		}

		unknownStatus, err := migrationRequestStatus(ctx, db, "v52-unknown")
		if err != nil || unknownStatus.State != rhiza.RequestStateUnknownOrExpired || unknownStatus.Receipt != nil {
			t.Fatalf("unknown status=%+v err=%v", unknownStatus, err)
		}
		wrapper := unknownExecuteWrapper{DB: db}
		if err := executeSchemaV52Safely(ctx, wrapper, schemaV52Request("v52-unknown")); !errors.Is(err, rhiza.ErrCommitUnknown) {
			t.Fatalf("unmigrated unknown v52 err=%v", err)
		}

		rejectReq := rhiza.ExecuteRequest{
			RequestID: "v52-rejected",
			Statements: []rhiza.SQLStatement{
				{SQL: `DELETE FROM goauthy_schema_migrations WHERE version = 999`, ExpectedRowsAffected: &one},
			},
		}
		if _, err := Execute(ctx, db, rejectReq); err == nil {
			t.Fatal("expected precondition failure")
		}
		rejectedStatus, err := migrationRequestStatus(ctx, db, rejectReq.RequestID)
		if err != nil || rejectedStatus.State != rhiza.RequestStateRejected || rejectedStatus.Receipt == nil || rejectedStatus.Receipt.Status != rhiza.MutationRejected {
			t.Fatalf("rejected status=%+v err=%v", rejectedStatus, err)
		}
		if err := executeSchemaV52Safely(ctx, wrapper, rejectReq); err == nil || errors.Is(err, rhiza.ErrCommitUnknown) {
			t.Fatalf("safe v52 rejected err=%v", err)
		}

		commitReq := schemaV52Request("v52-committed")
		if _, err := Execute(ctx, db, commitReq); err != nil {
			t.Fatal(err)
		}
		committedStatus, err := migrationRequestStatus(ctx, db, commitReq.RequestID)
		if err != nil || committedStatus.State != rhiza.RequestStateCommitted || committedStatus.Receipt == nil || committedStatus.Receipt.Status != rhiza.MutationCommitted {
			t.Fatalf("committed status=%+v err=%v", committedStatus, err)
		}
		if err := executeSchemaV52Safely(ctx, wrapper, commitReq); err != nil {
			t.Fatalf("safe v52 committed recovery err=%v", err)
		}
	})
}
