package backupschedule

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mrchypark/rhiza"
)

type unknownLeaseDB struct{ calls int }

func (db *unknownLeaseDB) KVCAS(context.Context, rhiza.KVMutationRequest) (rhiza.KVMutationResponse, error) {
	db.calls++
	return rhiza.KVMutationResponse{}, rhiza.ErrCommitUnknown
}
func (*unknownLeaseDB) KVGet(context.Context, rhiza.KVGetRequest) (rhiza.KVGetResponse, error) {
	panic("lease was not acquired")
}

func TestUnknownLeaseNeverRunsJob(t *testing.T) {
	db := &unknownLeaseDB{}
	called := false
	acquired, err := WithLease(t.Context(), db, "scope", time.Second, func(context.Context) error {
		called = true
		return nil
	})
	if acquired || called || db.calls != 1 || !errors.Is(err, rhiza.ErrCommitUnknown) {
		t.Fatalf("acquired=%v called=%v calls=%d err=%v", acquired, called, db.calls, err)
	}
}
