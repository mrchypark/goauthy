package managedha

import (
	"context"
	"errors"

	"github.com/mrchypark/goauthy/internal/storage"
)

// Ready requires both live managed admission and the expected application schema.
func (r *Runtime) Ready(ctx context.Context) error {
	if r == nil || r.Host == nil {
		return errors.New("managed host is required")
	}
	if err := r.Host.Ready(ctx); err != nil {
		return err
	}
	db, err := NewRetryingDatabase(r.Host)
	if err != nil {
		return err
	}
	return storage.CheckSchema(ctx, db)
}
