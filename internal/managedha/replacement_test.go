package managedha

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/rhiza/pkg/managedsql"
	"github.com/mrchypark/rhiza/pkg/operator"
)

func TestTrustLoopBoundaryValidation(t *testing.T) {
	t.Parallel()

	reconcile := func(context.Context) error { return nil }
	var nilRT *Runtime
	if err := nilRT.RunTrustLoop(context.Background(), reconcile, nil); err == nil {
		t.Fatal("nil RunTrustLoop succeeded")
	}

	unconfigured := &Runtime{}
	if err := unconfigured.RunTrustLoop(context.Background(), reconcile, nil); err == nil {
		t.Fatal("unconfigured RunTrustLoop succeeded")
	}

	var cfg managedsql.Config
	cfg.Store = &operator.V1Alpha2StatusStore{}
	closedRT := &Runtime{Host: &managedsql.Host{}, cfg: cfg, hasConfig: true}
	closedRT.closed.Store(true)

	if err := closedRT.RunTrustLoop(context.Background(), reconcile, nil); err == nil {
		t.Fatal("closed RunTrustLoop succeeded")
	}

	openRT := &Runtime{Host: &managedsql.Host{}, cfg: cfg, hasConfig: true}
	if err := openRT.RunTrustLoop(nil, reconcile, nil); err == nil {
		t.Fatal("nil context RunTrustLoop succeeded")
	}
	if err := openRT.RunTrustLoop(context.Background(), nil, nil); err == nil {
		t.Fatal("nil reconcile RunTrustLoop succeeded")
	}
}

func TestRunTrustLoopReportsErrorsAndExitsOnCancel(t *testing.T) {
	t.Parallel()

	var cfg managedsql.Config
	cfg.Store = &operator.V1Alpha2StatusStore{}
	rt := &Runtime{Host: &managedsql.Host{}, cfg: cfg, hasConfig: true}

	ctx, cancel := context.WithCancel(context.Background())
	var errCount atomic.Int32
	var reconcileCount atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- rt.RunTrustLoop(ctx, func(context.Context) error {
			reconcileCount.Add(1)
			return nil
		}, func(err error) {
			if err == nil {
				t.Error("onError received nil error")
			}
			if errCount.Add(1) >= 2 {
				cancel()
			}
		})
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunTrustLoop returned %v on cancel, want nil", err)
		}
	case <-time.After(6 * time.Second):
		cancel()
		t.Fatal("RunTrustLoop did not exit after cancel")
	}
	if errCount.Load() < 2 {
		t.Fatalf("expected >= 2 error callbacks, got %d", errCount.Load())
	}
	if reconcileCount.Load() != 0 {
		t.Fatalf("reconcile ran %d times without a stable membership", reconcileCount.Load())
	}
}
