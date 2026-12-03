package managedha

import (
	"testing"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestEnvelopeWriteKeepsFenceThroughManagedBoundary(t *testing.T) {
	h := &testHost{response: rhiza.ExecuteResponse{MutationReceipt: rhiza.MutationReceipt{Status: rhiza.MutationCommitted, Slot: 1}}}
	db := &Database{host: h}
	req := rhiza.ExecuteRequest{RequestID: "envelope", SQL: "INSERT INTO secret VALUES (?)", Args: []any{"ciphertext"}}
	if _, err := storage.ExecuteEnvelope(t.Context(), db, "key-a", req); err != nil {
		t.Fatal(err)
	}
	if h.executes != 1 || h.request.SQL != "" || len(h.request.Statements) != 2 || h.request.Statements[0].SQL != req.SQL || len(h.request.Statements[1].Args) != 2 || h.request.Statements[1].Args[0] != "key-a" || h.request.Statements[1].Args[1] != "key-a" {
		t.Fatalf("guarded request: %+v", h.request)
	}
}
