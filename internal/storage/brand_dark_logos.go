package storage

import (
	"context"
	"fmt"

	"github.com/mrchypark/rhiza"
)

// MigrateBrandDarkLogosSchema creates the optional dark-mode logo table (schema v137).
// Keeping dark logos in a separate table preserves existing client_logos and
// global_brand_logos rows, CHECK constraints, and legacy branding resolution.
func MigrateBrandDarkLogosSchema(ctx context.Context, db Database) error {
	_, err := Execute(ctx, db, rhiza.ExecuteRequest{
		RequestID: "goauthy-schema-v137-brand-dark-logos",
		Statements: []rhiza.SQLStatement{
			{SQL: `CREATE TABLE IF NOT EXISTS brand_dark_logos (
				scope TEXT NOT NULL CHECK(scope IN ('global','client')),
				client_id TEXT NOT NULL,
				res TEXT NOT NULL CHECK(res IN ('small','medium','large','custom','svg')),
				content_type TEXT NOT NULL CHECK(
					(res='svg' AND content_type='image/svg+xml') OR
					(res!='svg' AND content_type='image/webp')
				),
				data BLOB NOT NULL CHECK(length(data)>0),
				updated INTEGER NOT NULL CHECK(updated>=0),
				PRIMARY KEY(scope, client_id, res)
			) STRICT`},
			{SQL: `INSERT OR IGNORE INTO goauthy_schema_migrations(version) VALUES(137)`},
		},
	})
	if err != nil {
		return fmt.Errorf("create brand_dark_logos table: %w", err)
	}
	return nil
}
