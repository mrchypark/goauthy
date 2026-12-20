package storage

import (
	"context"
	"errors"

	"github.com/mrchypark/rhiza"
)

// UserTableMFAEvidenceGuard returns the final-admission predicate for a
// verified service-table MFA event. Callers must append its arguments in the
// same order. It deliberately checks the current policy revision and live
// source session so policy or account changes fail closed at final commit.
func UserTableMFAEvidenceGuard(tableID, userID, sessionDigest, clientID, purpose string, revision int64, nowUnixMilli any, proofDigest ...string) (string, []any) {
	query, args := UserTableMFAEvidenceQuery(tableID, userID, sessionDigest, clientID, purpose, revision, nowUnixMilli, proofDigest...)
	return "EXISTS (" + query + ")", args
}

// MigrateUserTableMFASchema installs the table-local MFA policy and evidence
// store. It remains exported for focused migration tests.
func MigrateUserTableMFASchema(ctx context.Context, db Database) error {
	state, err := db.Query(ctx, rhiza.QueryRequest{
		SQL:         "SELECT EXISTS(SELECT 1 FROM goauthy_schema_migrations WHERE version=129)",
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return err
	}
	if len(state.Rows) != 1 || len(state.Rows[0]) != 1 {
		return errors.New("invalid schema 129 inspection")
	}
	if state.Rows[0][0] == int64(1) {
		return nil
	}
	_, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "goauthy-schema-v129", Statements: []rhiza.SQLStatement{
		{SQL: "ALTER TABLE login_collection_definitions ADD COLUMN force_mfa INTEGER NOT NULL DEFAULT 0 CHECK(force_mfa IN (0,1))"},
		{SQL: `CREATE TABLE IF NOT EXISTS login_collection_webauthn_mfa_ceremonies (
			code_digest TEXT PRIMARY KEY NOT NULL CHECK(length(code_digest)=43),
			collection_id TEXT NOT NULL CHECK(length(collection_id) BETWEEN 2 AND 64),
			user_id TEXT NOT NULL CHECK(length(user_id) BETWEEN 1 AND 64),
			session_digest TEXT NOT NULL CHECK(length(session_digest)=43),
			client_id TEXT NOT NULL CHECK(length(client_id)<=256),
			purpose TEXT NOT NULL CHECK(length(purpose) BETWEEN 1 AND 64),
			policy_revision INTEGER NOT NULL CHECK(policy_revision>=1),
			session_json TEXT NOT NULL CHECK(length(session_json) BETWEEN 1 AND 65536),
			expires_at_unix_ms INTEGER NOT NULL CHECK(expires_at_unix_ms>=0),
			consumed_attempt TEXT CHECK(consumed_attempt IS NULL OR length(consumed_attempt)=22),
			consumed_at_unix_ms INTEGER CHECK(consumed_at_unix_ms IS NULL OR consumed_at_unix_ms>=0),
			CHECK((consumed_attempt IS NULL)=(consumed_at_unix_ms IS NULL))
		) STRICT`},
		{SQL: "CREATE INDEX IF NOT EXISTS login_collection_webauthn_mfa_ceremonies_expiry ON login_collection_webauthn_mfa_ceremonies(expires_at_unix_ms)"},
		{SQL: `CREATE TABLE IF NOT EXISTS login_collection_mfa_evidence (
			proof_digest TEXT PRIMARY KEY NOT NULL CHECK(length(proof_digest)=43),
			collection_id TEXT NOT NULL CHECK(length(collection_id) BETWEEN 2 AND 64),
			user_id TEXT NOT NULL CHECK(length(user_id) BETWEEN 1 AND 64),
			session_digest TEXT NOT NULL CHECK(length(session_digest)=43),
			client_id TEXT NOT NULL CHECK(length(client_id)<=256),
			purpose TEXT NOT NULL CHECK(length(purpose) BETWEEN 1 AND 64),
			policy_revision INTEGER NOT NULL CHECK(policy_revision>=1),
			verified_at_unix_ms INTEGER NOT NULL CHECK(verified_at_unix_ms>=0),
			expires_at_unix_ms INTEGER NOT NULL CHECK(expires_at_unix_ms>=verified_at_unix_ms),
			consumed_attempt TEXT CHECK(consumed_attempt IS NULL OR length(consumed_attempt)=22),
			consumed_at_unix_ms INTEGER CHECK(consumed_at_unix_ms IS NULL OR consumed_at_unix_ms>=0),
			CHECK((consumed_attempt IS NULL)=(consumed_at_unix_ms IS NULL))
		) STRICT`},
		{SQL: "CREATE INDEX IF NOT EXISTS login_collection_mfa_evidence_session ON login_collection_mfa_evidence(collection_id,user_id,session_digest,client_id,purpose,expires_at_unix_ms)"},
		{SQL: "INSERT INTO goauthy_schema_migrations(version) VALUES(129)"},
	}})
	return err
}
