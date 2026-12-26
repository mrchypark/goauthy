//go:build !rhiza_legacy_compat

package storage

import (
	"context"

	"github.com/mrchypark/rhiza"
)

// WithAsyncWrite requests quorum/local WAL durability without waiting for
// foreground object-store publication on HA clusters (Rhiza v0.51+) and skips
// the synchronous local backup barrier on Local before-ack nodes while
// retaining local WAL durability (Rhiza v0.55+).
func WithAsyncWrite(ctx context.Context) context.Context {
	return rhiza.WithAsyncWrite(ctx)
}

func setArchiveCodecOptions(config *rhiza.Config, compression, inline bool) error {
	config.ObjStoreArchiveCompression = compression
	config.ObjStoreArchiveInline = inline
	return nil
}

func setRuntimeTuning(config *rhiza.Config, tuning rhizaRuntimeTuning) error {
	config.WALSyncInterval = tuning.WALSyncInterval
	config.WALGroupCommitDelay = tuning.WALGroupCommitDelay
	config.WALAsyncPeriodicSync = tuning.WALAsyncPeriodicSync
	return nil
}
