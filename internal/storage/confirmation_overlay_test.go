//go:build confirmationproof

package storage

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/mrchypark/rhiza"
)

type confirmationRecoveryCall struct {
	db                *rhiza.DB
	submits, resolves int
	request           rhiza.ExecuteRequest
}

func (call *confirmationRecoveryCall) Execute(_ context.Context, request rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	call.submits++
	call.request = request
	return rhiza.ExecuteResponse{}, rhiza.ErrCommitUnknown
}

func (call *confirmationRecoveryCall) ResolveExecute(ctx context.Context, request rhiza.ExecuteRequest) (rhiza.ResolveExecuteResult, error) {
	call.resolves++
	if !reflect.DeepEqual(request, call.request) {
		panic("recovery changed exact request")
	}
	return call.db.ResolveExecute(ctx, request)
}

func TestConfirmationRecoveryPreservesStatementResults(t *testing.T) {
	ctx := t.Context()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "statement-recovery", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "schema", SQL: "CREATE TABLE proof(id INTEGER PRIMARY KEY, value TEXT NOT NULL)"}); err != nil {
		t.Fatal(err)
	}
	request := rhiza.ExecuteRequest{RequestID: "results", Statements: []rhiza.SQLStatement{
		{SQL: "INSERT INTO proof(value) VALUES ('first')"},
		{SQL: "INSERT INTO proof(value) VALUES ('second') RETURNING id, value", WantRows: true},
		{SQL: "UPDATE proof SET value='updated' WHERE id=1"},
	}}
	original, err := Execute(ctx, db, request)
	if err != nil {
		t.Fatal(err)
	}
	if len(original.Statements) != 3 || original.Statements[0].RowsAffected != 1 || original.Statements[1].RowsAffected != 0 || original.Statements[2].RowsAffected != 1 || !reflect.DeepEqual(original.Statements[1].Rows, [][]any{{int64(2), "second"}}) {
		t.Fatalf("original statement results=%+v", original.Statements)
	}
	call := &confirmationRecoveryCall{db: db}
	recovered, err := execute(ctx, call, request)
	if err != nil || call.submits != 1 || call.resolves != 1 || !reflect.DeepEqual(recovered, original) {
		t.Fatalf("recovered=%+v original=%+v calls=%+v err=%v", recovered, original, call, err)
	}
	rows, err := db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT id, value FROM proof ORDER BY id"})
	if err != nil || !reflect.DeepEqual(rows.Rows, [][]any{{int64(1), "updated"}, {int64(2), "second"}}) {
		t.Fatalf("rows=%v err=%v", rows.Rows, err)
	}
}

func TestConfirmationRecoveryRejectedBatchRollsBack(t *testing.T) {
	ctx := t.Context()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "rejected-batch", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "schema", SQL: "CREATE TABLE proof(id INTEGER PRIMARY KEY)"}); err != nil {
		t.Fatal(err)
	}
	one := int64(1)
	request := rhiza.ExecuteRequest{RequestID: "rejected", Statements: []rhiza.SQLStatement{
		{SQL: "INSERT INTO proof VALUES (1)"},
		{SQL: "INSERT INTO proof SELECT 2 WHERE 0", ExpectedRowsAffected: &one},
	}}
	original, err := Execute(ctx, db, request)
	if err == nil || original.ErrorCode != rhiza.MutationErrorCodePreconditionFailed {
		t.Fatalf("original=%+v err=%v", original, err)
	}
	call := &confirmationRecoveryCall{db: db}
	recovered, err := execute(ctx, call, request)
	if err == nil || errors.Is(err, rhiza.ErrCommitUnknown) || call.submits != 1 || call.resolves != 1 || !reflect.DeepEqual(recovered, original) {
		t.Fatalf("recovered=%+v original=%+v calls=%+v err=%v", recovered, original, call, err)
	}
	rows, err := db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT COUNT(*) FROM proof"})
	if err != nil || !reflect.DeepEqual(rows.Rows, [][]any{{int64(0)}}) {
		t.Fatalf("rows=%v err=%v", rows.Rows, err)
	}
}

func TestConfirmationRecoveryRechecksFingerprint(t *testing.T) {
	for _, rejected := range []bool{false, true} {
		t.Run(map[bool]string{false: "committed", true: "rejected"}[rejected], func(t *testing.T) {
			db, err := rhiza.Open(t.Context(), rhiza.Config{NodeID: "fingerprint", DataDir: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := Execute(t.Context(), db, rhiza.ExecuteRequest{RequestID: "schema", SQL: "CREATE TABLE proof(id INTEGER PRIMARY KEY)"}); err != nil {
				t.Fatal(err)
			}
			one := int64(1)
			predicate := 1
			if rejected {
				predicate = 0
			}
			original := rhiza.ExecuteRequest{RequestID: "collision", Statements: []rhiza.SQLStatement{{SQL: "INSERT INTO proof SELECT 1 WHERE ?=1", Args: []any{predicate}, ExpectedRowsAffected: &one}}}
			receipt, err := Execute(t.Context(), db, original)
			if (err != nil) != rejected {
				t.Fatalf("seed: %v", err)
			}
			for _, changed := range []bool{false, true} {
				request := original
				request.Statements = append([]rhiza.SQLStatement(nil), original.Statements...)
				if changed {
					request.Statements[0].Args = []any{1 - predicate}
				}
				call := &confirmationRecoveryCall{db: db}
				got, err := execute(t.Context(), call, request)
				if call.submits != 1 || call.resolves != 1 {
					t.Fatalf("submits=%d resolves=%d", call.submits, call.resolves)
				}
				if changed {
					if !errors.Is(err, rhiza.ErrCommitUnknown) || !errors.Is(err, rhiza.ErrRequestConflict) {
						t.Fatalf("conflicting recovery=%+v %v", got, err)
					}
				} else if got.Slot != receipt.Slot || got.Status != receipt.Status || (err != nil) != rejected || errors.Is(err, rhiza.ErrCommitUnknown) {
					t.Fatalf("exact recovery=%+v %v", got, err)
				}
			}
		})
	}
}
