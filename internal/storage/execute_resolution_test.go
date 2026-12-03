package storage

import (
	"context"
	"errors"
	"testing"

	"github.com/mrchypark/rhiza"
)

type resolutionDB struct {
	executes int
	result   rhiza.ResolveExecuteResult
	err      error
}

func (db *resolutionDB) Execute(context.Context, rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	db.executes++
	return rhiza.ExecuteResponse{}, rhiza.ErrCommitUnknown
}

func (db *resolutionDB) ResolveExecute(context.Context, rhiza.ExecuteRequest) (rhiza.ResolveExecuteResult, error) {
	return db.result, db.err
}

func TestExecuteUnknownNeverResubmits(t *testing.T) {
	for _, result := range []rhiza.ResolveExecuteResult{
		{State: rhiza.ResolveExecuteUnknownOrExpired},
		{State: rhiza.ResolveExecuteRetained, Receipt: &rhiza.MutationReceipt{Status: rhiza.MutationCommitted}, Durability: rhiza.ResolveExecuteDurabilityUnknown},
		{State: rhiza.ResolveExecuteRetained, Receipt: &rhiza.MutationReceipt{}, Durability: rhiza.ResolveExecuteDurabilityConfirmed},
	} {
		db := &resolutionDB{result: result}
		_, err := execute(t.Context(), db, rhiza.ExecuteRequest{RequestID: "unknown", SQL: "INSERT INTO proof VALUES (1)"})
		if !errors.Is(err, rhiza.ErrCommitUnknown) || db.executes != 1 {
			t.Fatalf("result=%+v executes=%d err=%v", result, db.executes, err)
		}
	}
}

func TestExecuteResolutionResultAndConflict(t *testing.T) {
	request := rhiza.ExecuteRequest{RequestID: "receipt", SQL: "INSERT INTO proof VALUES (1)"}
	for _, durability := range []rhiza.ResolveExecuteDurability{rhiza.ResolveExecuteDurabilityConfirmed, rhiza.ResolveExecuteDurabilityNotConfigured} {
		db := &resolutionDB{result: rhiza.ResolveExecuteResult{State: rhiza.ResolveExecuteRetained, Receipt: &rhiza.MutationReceipt{Status: rhiza.MutationCommitted}, Durability: durability, Statements: []rhiza.SQLStatementResult{{RowsAffected: 1}}}}
		response, err := execute(t.Context(), db, request)
		if err != nil || db.executes != 1 || len(response.Statements) != 1 || response.Statements[0].RowsAffected != 1 {
			t.Fatalf("response=%+v executes=%d err=%v", response, db.executes, err)
		}
	}
	db := &resolutionDB{err: rhiza.ErrRequestConflict}
	_, err := execute(t.Context(), db, request)
	if !errors.Is(err, rhiza.ErrCommitUnknown) || !errors.Is(err, rhiza.ErrRequestConflict) || db.executes != 1 {
		t.Fatalf("conflict: executes=%d err=%v", db.executes, err)
	}
}
