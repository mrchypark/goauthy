package storage

import (
	"context"
	"errors"

	"github.com/mrchypark/rhiza"
)

// migrateConsentGrants stores the durable per-subject, per-client consent
// decision. A row means the subject approved the stored scope set for that
// client. Revocation deletes the row; a later approval creates a new one.
func migrateConsentGrants(ctx context.Context, db Database) error {
	state, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT EXISTS(SELECT 1 FROM goauthy_schema_migrations WHERE version=118)`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return err
	}
	if len(state.Rows) != 1 || len(state.Rows[0]) != 1 {
		return errors.New("invalid schema 118 inspection")
	}
	if state.Rows[0][0] == int64(1) {
		return nil
	}
	_, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "goauthy-schema-v118", Statements: []rhiza.SQLStatement{
		{SQL: `CREATE TABLE oauth_consent_grants (
			subject TEXT NOT NULL,
			client_id TEXT NOT NULL,
			scopes_json TEXT NOT NULL,
			granted_at_unix_ms INTEGER NOT NULL,
			updated_at_unix_ms INTEGER NOT NULL,
			PRIMARY KEY (subject, client_id)
		) STRICT`},
		{SQL: `CREATE INDEX oauth_consent_grants_client ON oauth_consent_grants(client_id)`},
		{SQL: `INSERT INTO goauthy_schema_migrations(version) VALUES(118)`},
	}})
	return err
}
