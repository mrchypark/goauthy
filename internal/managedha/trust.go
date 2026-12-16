package managedha

import (
	"context"
	"errors"
	"time"
)

// RunTrustLoop follows certified membership. Only Rhiza changes the roster.
func (r *Runtime) RunTrustLoop(ctx context.Context, reconcile func(context.Context) error, onError func(error)) error {
	if r == nil || r.Host == nil || !r.hasConfig || r.closed.Load() || ctx == nil || reconcile == nil {
		return errors.New("managed runtime and trust callback required")
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var last string
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if r.closed.Load() {
				return nil
			}
			attempt, cancel := context.WithTimeout(ctx, 30*time.Second)
			snap, err := r.CurrentMembership(attempt)
			if err == nil && !snap.TransitionActive {
				var digest string
				digest, err = snap.TopologyDigest()
				if err == nil && digest != last {
					err = reconcile(attempt)
					if err == nil {
						last = digest
					}
				}
			}
			cancel()
			if err != nil && ctx.Err() == nil && onError != nil {
				onError(err)
			}
		}
	}
}
