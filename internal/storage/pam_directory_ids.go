package storage

import (
	"context"
	"errors"

	"github.com/mrchypark/rhiza"
)

// migratePAMDirectoryIDs stores stable POSIX identifiers for PAM/NSS output.
// Allocation is on first use; the numeric range starts above the usual system
// IDs so a host does not collide with local accounts.
func migratePAMDirectoryIDs(ctx context.Context, db Database) error {
	state, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT EXISTS(SELECT 1 FROM goauthy_schema_migrations WHERE version=120)`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return err
	}
	if len(state.Rows) != 1 || len(state.Rows[0]) != 1 {
		return errors.New("invalid schema 120 inspection")
	}
	if state.Rows[0][0] == int64(1) {
		return nil
	}
	_, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "goauthy-schema-v120", Statements: []rhiza.SQLStatement{
		{SQL: `CREATE TABLE pam_directory_ids (
			subject TEXT PRIMARY KEY NOT NULL,
			uid_number INTEGER NOT NULL UNIQUE CHECK (uid_number >= 20000),
			gid_number INTEGER NOT NULL CHECK (gid_number >= 20000)
		) STRICT`},
		{SQL: `CREATE TABLE pam_group_ids (
			name TEXT PRIMARY KEY NOT NULL,
			gid_number INTEGER NOT NULL UNIQUE CHECK (gid_number >= 40000)
		) STRICT`},
		{SQL: `INSERT INTO goauthy_schema_migrations(version) VALUES(120)`},
	}})
	return err
}
