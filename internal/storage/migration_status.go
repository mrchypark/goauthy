package storage

import (
	"context"
	"errors"

	"github.com/mrchypark/rhiza"
)

type requestStatusReader interface {
	RequestStatus(context.Context, rhiza.RequestStatusRequest) (rhiza.RequestStatusResponse, error)
}

func migrationRequestStatus(ctx context.Context, db Database, id string) (rhiza.RequestStatusResponse, error) {
	if IsNilDatabase(db) {
		return rhiza.RequestStatusResponse{}, errors.New("migration request status is unavailable")
	}
	statusDB, ok := db.(requestStatusReader)
	if !ok {
		return rhiza.RequestStatusResponse{}, errors.New("migration request status is unavailable")
	}
	return statusDB.RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: rhiza.RequestKindSQL, RequestID: id})
}
