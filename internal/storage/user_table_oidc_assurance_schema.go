package storage

import (
	"context"
	"errors"
	"github.com/mrchypark/rhiza"
)

func MigrateUserTableOIDCAssuranceSchema(ctx context.Context, db Database) error {
	state, err := db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT EXISTS(SELECT 1 FROM goauthy_schema_migrations WHERE version=133)", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return err
	}
	if len(state.Rows) != 1 || len(state.Rows[0]) != 1 {
		return errors.New("invalid schema 133 inspection")
	}
	if state.Rows[0][0] == int64(1) {
		return nil
	}
	_, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "goauthy-schema-v133", Statements: []rhiza.SQLStatement{
		{SQL: "ALTER TABLE user_table_oidc_sessions ADD COLUMN mfa_proof_digest TEXT CHECK(mfa_proof_digest IS NULL OR length(mfa_proof_digest)=43)"},
		{SQL: "ALTER TABLE user_table_oidc_sessions ADD COLUMN mfa_purpose TEXT CHECK(mfa_purpose IS NULL OR mfa_purpose IN ('oidc_authorize','device_approve','token_exchange'))"},
		{SQL: "ALTER TABLE user_table_oidc_sessions ADD COLUMN authenticated_at_unix_ms INTEGER CHECK(authenticated_at_unix_ms IS NULL OR authenticated_at_unix_ms>=0)"},
		{SQL: "INSERT INTO goauthy_schema_migrations(version) VALUES(133)"},
	}})
	return err
}
