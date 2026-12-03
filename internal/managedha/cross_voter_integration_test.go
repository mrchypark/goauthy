package managedha

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/mrchypark/rhiza"
)

func TestManagedHostCrossVoterCAS(t *testing.T) {
	for _, protocol := range []string{"rhiza-managed-request-append-only/v1", "rhiza-managed-request-graph-append-only/v1"} {
		t.Run(protocol, func(t *testing.T) { testManagedHostCrossVoterCAS(t, protocol) })
	}
}

func testManagedHostCrossVoterCAS(t *testing.T, protocol string) {
	hosts := hostFixture(t, protocol)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	for _, host := range hosts {
		for host.Ready(ctx) != nil {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	type result struct {
		response rhiza.KVMutationResponse
		err      error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for i := range 2 {
		db, err := NewRetryingDatabase(hosts[i])
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			<-start
			response, err := db.KVCAS(ctx, rhiza.KVMutationRequest{RequestID: fmt.Sprintf("cross-%d", i), Key: "cross", Value: []byte(fmt.Sprintf("value-%d", i))})
			results <- result{response, err}
		}()
	}
	close(start)
	applied := 0
	for range 2 {
		got := <-results
		if got.err != nil || got.response.Status != rhiza.MutationCommitted {
			t.Fatalf("cross-voter CAS: %+v err=%v", got.response, got.err)
		}
		if got.response.Applied {
			applied++
		}
	}
	if applied != 1 {
		t.Fatalf("cross-voter CAS winners=%d", applied)
	}
}
