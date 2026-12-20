package storage

import (
	"context"
	"errors"

	"github.com/mrchypark/rhiza"
)

// UserTableRBACDefinitionDeleteStatements removes all table-local RBAC state.
// Append the statements to the login-collection definition deletion command.
func UserTableRBACDefinitionDeleteStatements(tableID string) []rhiza.SQLStatement {
	return []rhiza.SQLStatement{
		{SQL: "DELETE FROM user_table_rbac_user_roles WHERE table_id=?", Args: []any{tableID}},
		{SQL: "DELETE FROM user_table_rbac_user_groups WHERE table_id=?", Args: []any{tableID}},
		{SQL: "DELETE FROM user_table_rbac_principal_versions WHERE table_id=?", Args: []any{tableID}},
		{SQL: "DELETE FROM user_table_rbac_roles WHERE table_id=?", Args: []any{tableID}},
		{SQL: "DELETE FROM user_table_rbac_groups WHERE table_id=?", Args: []any{tableID}},
	}
}

// migrateSchemaV128 adds table-local roles, groups, and principal revisions.
// Migrate must call this function after schema v127.
func migrateSchemaV128(ctx context.Context, db Database) error {
	state, err := db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT EXISTS(SELECT 1 FROM goauthy_schema_migrations WHERE version=128)", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return err
	}
	if len(state.Rows) != 1 || len(state.Rows[0]) != 1 {
		return errors.New("invalid schema 128 inspection")
	}
	if state.Rows[0][0] == int64(1) {
		return nil
	}
	_, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "goauthy-schema-v128", Statements: []rhiza.SQLStatement{
		{SQL: `CREATE TABLE user_table_rbac_roles (
			id TEXT PRIMARY KEY,
			table_id TEXT NOT NULL,
			name TEXT NOT NULL,
			meta_json TEXT,
			revision INTEGER NOT NULL CHECK(revision >= 1),
			created_at_unix_ms INTEGER NOT NULL,
			updated_at_unix_ms INTEGER NOT NULL,
			UNIQUE(table_id,name)
		) STRICT`},
		{SQL: `CREATE TABLE user_table_rbac_groups (
			id TEXT PRIMARY KEY,
			table_id TEXT NOT NULL,
			name TEXT NOT NULL,
			meta_json TEXT,
			revision INTEGER NOT NULL CHECK(revision >= 1),
			created_at_unix_ms INTEGER NOT NULL,
			updated_at_unix_ms INTEGER NOT NULL,
			UNIQUE(table_id,name)
		) STRICT`},
		{SQL: `CREATE TABLE user_table_rbac_user_roles (
			table_id TEXT NOT NULL,
			user_id TEXT NOT NULL,
			role_id TEXT NOT NULL,
			granted_at_unix_ms INTEGER NOT NULL,
			PRIMARY KEY(table_id,user_id,role_id)
		) STRICT`},
		{SQL: "CREATE INDEX user_table_rbac_user_roles_role ON user_table_rbac_user_roles(table_id,role_id)"},
		{SQL: `CREATE TABLE user_table_rbac_user_groups (
			table_id TEXT NOT NULL,
			user_id TEXT NOT NULL,
			group_id TEXT NOT NULL,
			granted_at_unix_ms INTEGER NOT NULL,
			PRIMARY KEY(table_id,user_id,group_id)
		) STRICT`},
		{SQL: "CREATE INDEX user_table_rbac_user_groups_group ON user_table_rbac_user_groups(table_id,group_id)"},
		{SQL: `CREATE TABLE user_table_rbac_principal_versions (
			table_id TEXT NOT NULL,
			user_id TEXT NOT NULL,
			revision INTEGER NOT NULL CHECK(revision >= 1),
			updated_at_unix_ms INTEGER NOT NULL,
			PRIMARY KEY(table_id,user_id)
		) STRICT`},
		{SQL: "INSERT INTO goauthy_schema_migrations(version) VALUES(128)"},
	}})
	return err
}
