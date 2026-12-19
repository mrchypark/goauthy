package storage

import (
	"context"
	"errors"

	"github.com/mrchypark/rhiza"
)

// MigrateUserTableMFALifecycleSchema records MFA-factor generations separately
// from credentials. A deleted final credential never recreates first-enrollment
// authority, and every factor mutation invalidates prior evidence.
func MigrateUserTableMFALifecycleSchema(ctx context.Context, db Database) error {
	state, err := db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT EXISTS(SELECT 1 FROM goauthy_schema_migrations WHERE version=131)", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return err
	}
	if len(state.Rows) != 1 || len(state.Rows[0]) != 1 {
		return errors.New("invalid schema 131 inspection")
	}
	if state.Rows[0][0] == int64(1) {
		return nil
	}
	_, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "goauthy-schema-v131", Statements: []rhiza.SQLStatement{
		{SQL: `CREATE TABLE IF NOT EXISTS login_collection_mfa_lifecycle (
			collection_id TEXT NOT NULL CHECK(length(collection_id) BETWEEN 2 AND 64),
			user_id TEXT NOT NULL CHECK(length(user_id) BETWEEN 1 AND 64),
			epoch INTEGER NOT NULL CHECK(epoch>=1),
			ever_enrolled INTEGER NOT NULL CHECK(ever_enrolled IN (0,1)),
			updated_at_unix_ms INTEGER NOT NULL CHECK(updated_at_unix_ms>=0),
			PRIMARY KEY(collection_id,user_id)
		) STRICT`},
		// Existing credentials prove that the account has previously completed
		// enrollment. Preserve that fact before any later credential deletion.
		{SQL: `INSERT OR IGNORE INTO login_collection_mfa_lifecycle(collection_id,user_id,epoch,ever_enrolled,updated_at_unix_ms)
			SELECT collection_id,user_id,1,1,MIN(registered_at_unix_ms)
			FROM login_collection_webauthn_credentials GROUP BY collection_id,user_id`},
		{SQL: "ALTER TABLE login_collection_webauthn_mfa_ceremonies ADD COLUMN mfa_epoch INTEGER NOT NULL DEFAULT 1 CHECK(mfa_epoch>=1)"},
		{SQL: "ALTER TABLE login_collection_mfa_evidence ADD COLUMN mfa_epoch INTEGER NOT NULL DEFAULT 1 CHECK(mfa_epoch>=1)"},
		{SQL: "INSERT INTO goauthy_schema_migrations(version) VALUES(131)"},
	}})
	return err
}
