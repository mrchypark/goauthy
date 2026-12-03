package storage

import (
	"context"

	"github.com/mrchypark/rhiza"
)

// Database is the SQL contract required by schema migrations and stores.
type Database interface {
	Executor
	Query(context.Context, rhiza.QueryRequest) (rhiza.QueryResponse, error)
}
