//go:build rhiza_legacy_compat

package storage

import (
	"context"
	"fmt"

	"github.com/mrchypark/rhiza"
)

// WithAsyncWrite is a no-op when compiling against historical Rhiza versions
// in scripts/test-rhiza-local-upgrade.sh.
func WithAsyncWrite(ctx context.Context) context.Context {
	return ctx
}

func setArchiveCodecOptions(_ *rhiza.Config, compression, inline bool) error {
	if !compression && !inline {
		return nil
	}
	return fmt.Errorf("current Rhiza version does not support archive compression/inline options")
}

func setRuntimeTuning(_ *rhiza.Config, tuning rhizaRuntimeTuning) error {
	if tuning.isZero() {
		return nil
	}
	return fmt.Errorf("current Rhiza version does not support v0.55 runtime tuning options")
}
