package dpop

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mrchypark/rhiza"
)

type unavailableDatabase struct{ writes int }

func (db *unavailableDatabase) Execute(context.Context, rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	db.writes++
	return rhiza.ExecuteResponse{}, rhiza.ErrCommitUnknown
}
func (*unavailableDatabase) ResolveExecute(context.Context, rhiza.ExecuteRequest) (rhiza.ResolveExecuteResult, error) {
	return rhiza.ResolveExecuteResult{State: rhiza.ResolveExecuteUnknownOrExpired}, nil
}
func (*unavailableDatabase) Query(context.Context, rhiza.QueryRequest) (rhiza.QueryResponse, error) {
	return rhiza.QueryResponse{}, errors.New("read unavailable")
}

func TestNonceUnknownDatabaseDoesNotIssue(t *testing.T) {
	db := &unavailableDatabase{}
	nonce, err := NewStore(db).IssueNonce(t.Context(), "client", "key", time.Now())
	if nonce != "" || !errors.Is(err, rhiza.ErrCommitUnknown) || db.writes != 1 {
		t.Fatalf("nonce=%q writes=%d err=%v", nonce, db.writes, err)
	}
}
