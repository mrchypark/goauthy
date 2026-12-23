//go:build rhiza_legacy_compat

package storage

import "context"

// WithAsyncWrite is a no-op when compiling against historical Rhiza versions
// in scripts/test-rhiza-local-upgrade.sh.
func WithAsyncWrite(ctx context.Context) context.Context {
	return ctx
}
