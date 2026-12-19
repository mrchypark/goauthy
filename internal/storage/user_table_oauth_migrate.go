package storage

import (
	"context"
	"errors"

	"github.com/mrchypark/rhiza"
)

// migrateSchemaV130 records the direct table session that approved a
// table-bound device grant. Legacy and global grants retain NULL values.
func migrateSchemaV130(ctx context.Context, db Database) error {
	state, err := db.Query(ctx, rhiza.QueryRequest{
		SQL:         "SELECT EXISTS(SELECT 1 FROM goauthy_schema_migrations WHERE version=130)",
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return err
	}
	if len(state.Rows) != 1 || len(state.Rows[0]) != 1 {
		return errors.New("invalid schema 130 inspection")
	}
	if state.Rows[0][0] == int64(1) {
		return nil
	}
	_, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "goauthy-schema-v130", Statements: []rhiza.SQLStatement{
		{SQL: "ALTER TABLE oauth_device_grants ADD COLUMN table_id TEXT"},
		{SQL: "ALTER TABLE oauth_device_grants ADD COLUMN source_session_digest TEXT CHECK(source_session_digest IS NULL OR length(source_session_digest)=43)"},
		{SQL: "INSERT INTO goauthy_schema_migrations(version) VALUES(130)"},
	}})
	return err
}
