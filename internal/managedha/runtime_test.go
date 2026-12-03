package managedha

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"

	"github.com/mrchypark/rhiza/pkg/managedbootstrap"
)

func TestCloseOrdersAndPreservesErrors(t *testing.T) {
	hostErr, cleanupErr := errors.New("host"), errors.New("cleanup")
	var calls []string
	r := &Runtime{
		closeHost: func() error { calls = append(calls, "host"); return hostErr },
		cleanup:   func() error { calls = append(calls, "cleanup"); return cleanupErr },
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			err := r.Close()
			if !errors.Is(err, hostErr) || !errors.Is(err, cleanupErr) {
				t.Errorf("Close: %v", err)
			}
		})
	}
	wg.Wait()
	if !reflect.DeepEqual(calls, []string{"host", "cleanup"}) {
		t.Fatalf("cleanup order: %v", calls)
	}
	if !r.closed.Load() {
		t.Fatal("expected Runtime.closed to be true after Close")
	}
}

func TestOpenRejectsUnverifiedBootstrap(t *testing.T) {
	r, err := Open(context.Background(), managedbootstrap.ConfigRequest{})
	if err == nil || r != nil {
		t.Fatalf("Open returned runtime %v, error %v", r, err)
	}
}
