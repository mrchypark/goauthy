//go:build !rhiza_legacy_compat

package storage

import (
	"context"

	"github.com/mrchypark/rhiza"
)

// WithAsyncWrite requests quorum/local WAL durability without waiting for
// foreground object-store publication on HA clusters (Rhiza v0.51+).
func WithAsyncWrite(ctx context.Context) context.Context {
	return rhiza.WithAsyncWrite(ctx)
}
