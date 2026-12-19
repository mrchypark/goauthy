package storage

import (
	"context"
	"errors"

	"github.com/mrchypark/rhiza"
)

// MigrateUserTableMFAProviderTrustSchema adds explicit upstream MFA trust and
// recovery state. A table must opt in to each provider; an upstream login is
// never MFA evidence by default.
func MigrateUserTableMFAProviderTrustSchema(ctx context.Context, db Database) error {
	state, err := db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT EXISTS(SELECT 1 FROM goauthy_schema_migrations WHERE version=132)", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return err
	}
	if len(state.Rows) != 1 || len(state.Rows[0]) != 1 {
		return errors.New("invalid schema 132 inspection")
	}
	if state.Rows[0][0] == int64(1) {
		return nil
	}
	_, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "goauthy-schema-v132", Statements: []rhiza.SQLStatement{
		{SQL: "ALTER TABLE login_collection_definitions ADD COLUMN trusted_mfa_provider_ids_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(trusted_mfa_provider_ids_json) AND json_type(trusted_mfa_provider_ids_json)='array')"},
		{SQL: "ALTER TABLE login_collection_mfa_lifecycle ADD COLUMN recovery_pending INTEGER NOT NULL DEFAULT 0 CHECK(recovery_pending IN (0,1))"},
		{SQL: "ALTER TABLE login_collection_mfa_lifecycle ADD COLUMN recovery_until_unix_ms INTEGER NOT NULL DEFAULT 0 CHECK(recovery_until_unix_ms>=0)"},
		{SQL: "ALTER TABLE login_collection_mfa_evidence ADD COLUMN source TEXT NOT NULL DEFAULT 'webauthn' CHECK(source IN ('webauthn','upstream_provider'))"},
		{SQL: "ALTER TABLE login_collection_mfa_evidence ADD COLUMN provider_id TEXT"},
		{SQL: "ALTER TABLE login_collection_mfa_evidence ADD COLUMN provider_snapshot_json TEXT"},
		{SQL: "INSERT INTO goauthy_schema_migrations(version) VALUES(132)"},
	}})
	return err
}
