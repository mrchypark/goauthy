package storage

import (
	"context"
	"errors"

	"github.com/mrchypark/rhiza"
)

// MigrateUserTableDirectMFASessionSchema records an exact MFA proof on a
// table browser/API session. Pending primary sessions keep these fields NULL.
func MigrateUserTableDirectMFASessionSchema(ctx context.Context, db Database) error {
	state, err := db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT EXISTS(SELECT 1 FROM goauthy_schema_migrations WHERE version=134)", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return err
	}
	if len(state.Rows) != 1 || len(state.Rows[0]) != 1 {
		return errors.New("invalid schema 134 inspection")
	}
	if state.Rows[0][0] == int64(1) {
		return nil
	}
	_, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "goauthy-schema-v134", Statements: []rhiza.SQLStatement{
		{SQL: "ALTER TABLE login_collection_sessions ADD COLUMN mfa_proof_digest TEXT CHECK(mfa_proof_digest IS NULL OR length(mfa_proof_digest)=43)"},
		{SQL: "ALTER TABLE login_collection_sessions ADD COLUMN mfa_epoch INTEGER CHECK(mfa_epoch IS NULL OR mfa_epoch>=1)"},
		{SQL: "ALTER TABLE login_collection_sessions ADD COLUMN mfa_policy_revision INTEGER CHECK(mfa_policy_revision IS NULL OR mfa_policy_revision>=1)"},
		{SQL: "ALTER TABLE login_collection_sessions ADD COLUMN mfa_authenticated_at_unix_ms INTEGER CHECK(mfa_authenticated_at_unix_ms IS NULL OR mfa_authenticated_at_unix_ms>=0)"},
		{SQL: "ALTER TABLE login_collection_sessions ADD COLUMN mfa_source TEXT CHECK(mfa_source IS NULL OR mfa_source IN ('webauthn','upstream_provider'))"},
		{SQL: "INSERT INTO goauthy_schema_migrations(version) VALUES(134)"},
	}})
	return err
}
