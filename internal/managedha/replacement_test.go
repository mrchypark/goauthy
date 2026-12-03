package managedha

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/managedsql"
	"github.com/mrchypark/rhiza/pkg/operator"
)

func TestReplacementBoundaryValidation(t *testing.T) {
	t.Parallel()

	var nilRT *Runtime
	if err := nilRT.ReconcileReplacementOnce(context.Background()); err == nil {
		t.Fatal("nil ReconcileReplacementOnce succeeded")
	}
	if err := nilRT.RunReplacementLoop(context.Background(), ReplacementOptions{}); err == nil {
		t.Fatal("nil RunReplacementLoop succeeded")
	}
	if err := nilRT.LeaveVoter(context.Background(), "node-1"); err == nil {
		t.Fatal("nil LeaveVoter succeeded")
	}

	unconfigured := &Runtime{}
	if err := unconfigured.ReconcileReplacementOnce(context.Background()); err == nil {
		t.Fatal("unconfigured ReconcileReplacementOnce succeeded")
	}
	if err := unconfigured.RunReplacementLoop(context.Background(), ReplacementOptions{}); err == nil {
		t.Fatal("unconfigured RunReplacementLoop succeeded")
	}
	if err := unconfigured.LeaveVoter(context.Background(), "node-1"); err == nil {
		t.Fatal("unconfigured LeaveVoter succeeded")
	}

	var cfg managedsql.Config
	cfg.Store = &operator.V1Alpha2StatusStore{}
	closedRT := &Runtime{Host: &managedsql.Host{}, cfg: cfg, hasConfig: true}
	closedRT.closed.Store(true)

	if err := closedRT.ReconcileReplacementOnce(context.Background()); err == nil {
		t.Fatal("closed ReconcileReplacementOnce succeeded")
	}
	if err := closedRT.RunReplacementLoop(context.Background(), ReplacementOptions{}); err == nil {
		t.Fatal("closed RunReplacementLoop succeeded")
	}
	if err := closedRT.LeaveVoter(context.Background(), "node-1"); err == nil {
		t.Fatal("closed LeaveVoter succeeded")
	}

	openRT := &Runtime{Host: &managedsql.Host{}, cfg: cfg, hasConfig: true}
	if err := openRT.RunReplacementLoop(context.Background(), ReplacementOptions{PeerPort: 70000}); err == nil {
		t.Fatal("out-of-range PeerPort accepted")
	}
	if err := openRT.RunReplacementLoop(context.Background(), ReplacementOptions{PeerPort: -1}); err == nil {
		t.Fatal("negative PeerPort accepted")
	}
	if err := openRT.LeaveVoter(context.Background(), "  "); !errors.Is(err, rhiza.ErrInvalidRequest) {
		t.Fatalf("blank LeaveVoter err=%v, want ErrInvalidRequest", err)
	}
	if err := openRT.LeaveVoter(nil, "node-1"); err == nil {
		t.Fatal("nil context LeaveVoter accepted")
	}
}

func TestRunReplacementLoopReportsErrorsAndExitsOnCancel(t *testing.T) {
	t.Parallel()

	var cfg managedsql.Config
	cfg.Store = &operator.V1Alpha2StatusStore{}
	rt := &Runtime{Host: &managedsql.Host{}, cfg: cfg, hasConfig: true}

	ctx, cancel := context.WithCancel(context.Background())
	var errCount atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- rt.RunReplacementLoop(ctx, ReplacementOptions{
			Interval:       20 * time.Millisecond,
			AttemptTimeout: 500 * time.Millisecond,
			OnError: func(err error) {
				if err == nil {
					t.Error("OnError received nil error")
				}
				if errCount.Add(1) >= 2 {
					cancel()
				}
			},
		})
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunReplacementLoop returned %v on cancel, want nil", err)
		}
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("RunReplacementLoop did not exit after cancel")
	}
	if errCount.Load() < 2 {
		t.Fatalf("expected >= 2 error callbacks, got %d", errCount.Load())
	}
}
