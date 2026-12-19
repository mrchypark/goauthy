package storage

import (
	"context"
	"errors"

	"github.com/mrchypark/rhiza"
)

// UserTableDeviceApprovalEvidenceGuard binds captured device assurance to one
// immutable MFA event. It prevents a later event from reviving that approval.
func UserTableDeviceApprovalEvidenceGuard(tableID, userID, sessionDigest, clientID, purpose string, revision int64, now any, proofDigest string, authenticatedAt int64) (string, []any) {
	query, args := UserTableMFAEvidenceQuery(tableID, userID, sessionDigest, clientID, purpose, revision, now, proofDigest)
	return "EXISTS (" + query + " AND e.verified_at_unix_ms=?)", append(args, authenticatedAt)
}

// MigrateUserTableDeviceAssuranceSchema adds the captured table OIDC session
// reference to device grants. The migration chain invokes this at version 135.
func MigrateUserTableDeviceAssuranceSchema(ctx context.Context, db Database) error {
	state, err := db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT EXISTS(SELECT 1 FROM goauthy_schema_migrations WHERE version=135)", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return err
	}
	if len(state.Rows) != 1 || len(state.Rows[0]) != 1 {
		return errors.New("invalid schema 135 inspection")
	}
	if state.Rows[0][0] == int64(1) {
		return nil
	}
	_, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "goauthy-schema-v135", Statements: []rhiza.SQLStatement{
		{SQL: "ALTER TABLE oauth_device_grants ADD COLUMN table_oidc_session_id TEXT CHECK(table_oidc_session_id IS NULL OR length(table_oidc_session_id)=43)"},
		{SQL: "INSERT INTO goauthy_schema_migrations(version) VALUES(135)"},
	}})
	return err
}
