// Package managedha owns the lifecycle of a verified Rhiza managed host.
package managedha

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/mrchypark/rhiza/pkg/managedbootstrap"
	"github.com/mrchypark/rhiza/pkg/managedsql"
)

// Runtime owns Host and the bootstrap resources backing it. Call Close after
// all application users have stopped; readiness is determined by Host.Ready.
type Runtime struct {
	Host      *managedsql.Host
	cfg       managedsql.Config
	hasConfig bool
	peerPort  int
	closed    atomic.Bool
	once      sync.Once
	closeHost func() error
	cleanup   func() error
	closeErr  error
}

// Open validates the live bootstrap identity before opening a paused host.
// It does not admit application traffic or wait for quorum.
func Open(ctx context.Context, request managedbootstrap.ConfigRequest) (*Runtime, error) {
	cfg, cleanup, err := managedbootstrap.LoadConfig(ctx, request)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("load managed bootstrap: %w", err), runCleanup(cleanup))
	}
	host, err := managedsql.Open(ctx, cfg)
	if err != nil {
		var closeErr error
		if host != nil {
			closeErr = host.Close()
		}
		return nil, errors.Join(fmt.Errorf("open managed host: %w", err), closeErr, runCleanup(cleanup))
	}
	return &Runtime{Host: host, cfg: cfg, hasConfig: true, closeHost: host.Close, cleanup: cleanup}, nil
}

// Close stops the host before releasing bootstrap resources, exactly once.
func (r *Runtime) Close() error {
	if r == nil {
		return nil
	}
	r.closed.Store(true)
	r.once.Do(func() {
		r.closeErr = errors.Join(runCleanup(r.closeHost), runCleanup(r.cleanup))
	})
	return r.closeErr
}

func runCleanup(fn func() error) error {
	if fn == nil {
		return nil
	}
	return fn()
}
