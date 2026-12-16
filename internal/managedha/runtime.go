// Package managedha owns the lifecycle of a verified Rhiza managed host.
package managedha

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/mrchypark/rhiza/pkg/managedbootstrap"
	"github.com/mrchypark/rhiza/pkg/managedruntime"
	"github.com/mrchypark/rhiza/pkg/managedsql"
	"github.com/mrchypark/rhiza/pkg/operator"
	"github.com/mrchypark/rhiza/pkg/quepaxa"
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

// Open lets Rhiza own identity verification, voter replacement and shutdown.
// Keep the Host API for ResolveExecute and the CR reference for DCR trust.
func Open(ctx context.Context, request managedbootstrap.ConfigRequest) (*Runtime, error) {
	rt, err := managedruntime.Open(ctx, managedruntime.RuntimeRequest(request))
	if err != nil {
		return nil, fmt.Errorf("open managed runtime: %w", err)
	}
	// The emptyDir identity is bound to the verified Pod UID by Rhiza v1alpha2.
	id := sha256.Sum256([]byte("rhiza-managed-node-v1\x00" + request.PodUID))
	cfg := managedsql.Config{Store: &operator.V1Alpha2StatusStore{Kube: request.Kube}, Ref: request.Ref}
	cfg.Runtime.NodeID = quepaxa.NodeID(fmt.Sprintf("rhiza-n-%x", id))
	return &Runtime{Host: rt.Host(), cfg: cfg, hasConfig: true, closeHost: rt.Close}, nil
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
