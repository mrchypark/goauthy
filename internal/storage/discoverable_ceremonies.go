package storage

import (
	"context"
	"errors"

	"github.com/mrchypark/rhiza"
)

// migrateDiscoverableCeremonies widens the ceremony purpose constraint to
// allow username-less passkey assertions. A subjectless discoverable ceremony
// carries its interaction digest like a normal login ceremony.
func migrateDiscoverableCeremonies(ctx context.Context, db Database) error {
	state, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT EXISTS(SELECT 1 FROM goauthy_schema_migrations WHERE version=119)`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return err
	}
	if len(state.Rows) != 1 || len(state.Rows[0]) != 1 {
		return errors.New("invalid schema 119 inspection")
	}
	if state.Rows[0][0] == int64(1) {
		return nil
	}
	exists, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='identity_webauthn_ceremonies')`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return err
	}
	if len(exists.Rows) != 1 || len(exists.Rows[0]) != 1 {
		return errors.New("invalid schema 119 table inspection")
	}
	if exists.Rows[0][0] != int64(1) {
		_, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "goauthy-schema-v119", Statements: []rhiza.SQLStatement{
			{SQL: `CREATE TABLE identity_webauthn_ceremonies (
				code_digest TEXT PRIMARY KEY NOT NULL CHECK (length(code_digest) = 43),
				purpose TEXT NOT NULL CHECK (purpose IN ('register', 'login', 'discoverable')),
				subject TEXT NOT NULL,
				session_digest TEXT NOT NULL CHECK (length(session_digest) = 43),
				interaction_digest TEXT CHECK (interaction_digest IS NULL OR length(interaction_digest) = 43),
				passkey_name TEXT CHECK (passkey_name IS NULL OR length(passkey_name) BETWEEN 1 AND 32),
				session_json TEXT NOT NULL CHECK (length(session_json) > 0),
				expires_at_unix_ms INTEGER NOT NULL CHECK (expires_at_unix_ms >= 0),
				consumed_attempt TEXT CHECK (consumed_attempt IS NULL OR length(consumed_attempt) = 22),
				consumed_at_unix_ms INTEGER CHECK (consumed_at_unix_ms IS NULL OR consumed_at_unix_ms >= 0),
				CHECK ((consumed_attempt IS NULL) = (consumed_at_unix_ms IS NULL)),
				CHECK ((purpose = 'register' AND interaction_digest IS NULL AND passkey_name IS NOT NULL) OR
					(purpose IN ('login', 'discoverable') AND interaction_digest IS NOT NULL AND passkey_name IS NULL))
			) STRICT`},
			{SQL: `CREATE INDEX identity_webauthn_ceremonies_expiry ON identity_webauthn_ceremonies(expires_at_unix_ms)`},
			{SQL: `CREATE INDEX identity_webauthn_ceremonies_subject ON identity_webauthn_ceremonies(subject)`},
			{SQL: `INSERT INTO goauthy_schema_migrations(version) VALUES(119)`},
		}})
		return err
	}
	_, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "goauthy-schema-v119", Statements: []rhiza.SQLStatement{
		{SQL: `CREATE TABLE identity_webauthn_ceremonies_v119 (
			code_digest TEXT PRIMARY KEY NOT NULL CHECK (length(code_digest) = 43),
			purpose TEXT NOT NULL CHECK (purpose IN ('register', 'login', 'discoverable')),
			subject TEXT NOT NULL,
			session_digest TEXT NOT NULL CHECK (length(session_digest) = 43),
			interaction_digest TEXT CHECK (interaction_digest IS NULL OR length(interaction_digest) = 43),
			passkey_name TEXT CHECK (passkey_name IS NULL OR length(passkey_name) BETWEEN 1 AND 32),
			session_json TEXT NOT NULL CHECK (length(session_json) > 0),
			expires_at_unix_ms INTEGER NOT NULL CHECK (expires_at_unix_ms >= 0),
			consumed_attempt TEXT CHECK (consumed_attempt IS NULL OR length(consumed_attempt) = 22),
			consumed_at_unix_ms INTEGER CHECK (consumed_at_unix_ms IS NULL OR consumed_at_unix_ms >= 0),
			CHECK ((consumed_attempt IS NULL) = (consumed_at_unix_ms IS NULL)),
			CHECK ((purpose = 'register' AND interaction_digest IS NULL AND passkey_name IS NOT NULL) OR
				(purpose IN ('login', 'discoverable') AND interaction_digest IS NOT NULL AND passkey_name IS NULL))
		) STRICT`},
		{SQL: `INSERT INTO identity_webauthn_ceremonies_v119 (code_digest,purpose,subject,session_digest,interaction_digest,passkey_name,session_json,expires_at_unix_ms,consumed_attempt,consumed_at_unix_ms)
			SELECT code_digest,purpose,subject,session_digest,interaction_digest,passkey_name,session_json,expires_at_unix_ms,consumed_attempt,consumed_at_unix_ms FROM identity_webauthn_ceremonies`},
		{SQL: `DROP TABLE identity_webauthn_ceremonies`},
		{SQL: `ALTER TABLE identity_webauthn_ceremonies_v119 RENAME TO identity_webauthn_ceremonies`},
		{SQL: `CREATE INDEX identity_webauthn_ceremonies_expiry ON identity_webauthn_ceremonies(expires_at_unix_ms)`},
		{SQL: `CREATE INDEX identity_webauthn_ceremonies_subject ON identity_webauthn_ceremonies(subject)`},
		{SQL: `INSERT INTO goauthy_schema_migrations(version) VALUES(119)`},
	}})
	return err
}
