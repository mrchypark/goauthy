package storage

import (
	"context"
	"errors"

	"github.com/mrchypark/rhiza"
)

// MigrateTOTPSchema installs schema v136: envelope-encrypted RFC 6238 TOTP
// credentials for both global (_admin) and service user tables, and widens
// login_collection_mfa_evidence.source and login_collection_sessions.mfa_source
// to admit 'totp'. Uses CREATE _copy -> DROP -> CREATE -> DROP _copy instead of
// ALTER TABLE RENAME TO so upgrades from older schema snapshots do not fail
// SQLite's global schema re-validation.
func MigrateTOTPSchema(ctx context.Context, db Database) error {
	state, err := db.Query(ctx, rhiza.QueryRequest{
		SQL:         "SELECT EXISTS(SELECT 1 FROM goauthy_schema_migrations WHERE version=136)",
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return err
	}
	if len(state.Rows) != 1 || len(state.Rows[0]) != 1 {
		return errors.New("invalid schema 136 inspection")
	}
	if state.Rows[0][0] == int64(1) {
		return nil
	}
	stmts := []rhiza.SQLStatement{
		{SQL: `CREATE TABLE IF NOT EXISTS identity_totp_credentials (
			subject TEXT PRIMARY KEY NOT NULL CHECK(length(subject) BETWEEN 1 AND 255),
			secret_envelope BLOB NOT NULL CHECK(length(secret_envelope) BETWEEN 1 AND 4096),
			enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
			last_used_step INTEGER NOT NULL DEFAULT -1 CHECK(last_used_step>=-1),
			revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>=1),
			created_at_unix_ms INTEGER NOT NULL CHECK(created_at_unix_ms>=0),
			verified_at_unix_ms INTEGER CHECK(verified_at_unix_ms IS NULL OR verified_at_unix_ms>=0),
			updated_at_unix_ms INTEGER NOT NULL CHECK(updated_at_unix_ms>=0),
			CHECK(enabled=0 OR verified_at_unix_ms IS NOT NULL)
		) STRICT`},
		{SQL: `CREATE TABLE IF NOT EXISTS login_collection_totp_credentials (
			collection_id TEXT NOT NULL CHECK(length(collection_id) BETWEEN 2 AND 64),
			user_id TEXT NOT NULL CHECK(length(user_id) BETWEEN 1 AND 64),
			secret_envelope BLOB NOT NULL CHECK(length(secret_envelope) BETWEEN 1 AND 4096),
			enabled INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0,1)),
			last_used_step INTEGER NOT NULL DEFAULT -1 CHECK(last_used_step>=-1),
			revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>=1),
			created_at_unix_ms INTEGER NOT NULL CHECK(created_at_unix_ms>=0),
			verified_at_unix_ms INTEGER CHECK(verified_at_unix_ms IS NULL OR verified_at_unix_ms>=0),
			updated_at_unix_ms INTEGER NOT NULL CHECK(updated_at_unix_ms>=0),
			PRIMARY KEY(collection_id, user_id),
			CHECK(enabled=0 OR verified_at_unix_ms IS NOT NULL)
		) STRICT`},
		{SQL: `CREATE TABLE login_collection_mfa_evidence_v136_copy (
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
			mfa_epoch INTEGER NOT NULL DEFAULT 0 CHECK(mfa_epoch>=0),
			source TEXT NOT NULL DEFAULT 'webauthn' CHECK(source IN ('webauthn','upstream_provider','totp')),
			provider_id TEXT,
			provider_snapshot_json TEXT,
			CHECK((consumed_attempt IS NULL)=(consumed_at_unix_ms IS NULL))
		) STRICT`},
		{SQL: `INSERT INTO login_collection_mfa_evidence_v136_copy (
			proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,
			verified_at_unix_ms,expires_at_unix_ms,consumed_attempt,consumed_at_unix_ms,
			mfa_epoch,source,provider_id,provider_snapshot_json
		) SELECT
			proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,
			verified_at_unix_ms,expires_at_unix_ms,consumed_attempt,consumed_at_unix_ms,
			mfa_epoch,source,provider_id,provider_snapshot_json
		FROM login_collection_mfa_evidence`},
		{SQL: "DROP INDEX IF EXISTS login_collection_mfa_evidence_session"},
		{SQL: "DROP TABLE login_collection_mfa_evidence"},
		{SQL: `CREATE TABLE login_collection_mfa_evidence (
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
			mfa_epoch INTEGER NOT NULL DEFAULT 0 CHECK(mfa_epoch>=0),
			source TEXT NOT NULL DEFAULT 'webauthn' CHECK(source IN ('webauthn','upstream_provider','totp')),
			provider_id TEXT,
			provider_snapshot_json TEXT,
			CHECK((consumed_attempt IS NULL)=(consumed_at_unix_ms IS NULL))
		) STRICT`},
		{SQL: `INSERT INTO login_collection_mfa_evidence (
			proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,
			verified_at_unix_ms,expires_at_unix_ms,consumed_attempt,consumed_at_unix_ms,
			mfa_epoch,source,provider_id,provider_snapshot_json
		) SELECT
			proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,
			verified_at_unix_ms,expires_at_unix_ms,consumed_attempt,consumed_at_unix_ms,
			mfa_epoch,source,provider_id,provider_snapshot_json
		FROM login_collection_mfa_evidence_v136_copy`},
		{SQL: "DROP TABLE login_collection_mfa_evidence_v136_copy"},
		{SQL: "CREATE INDEX IF NOT EXISTS login_collection_mfa_evidence_session ON login_collection_mfa_evidence(collection_id,user_id,session_digest,client_id,purpose,expires_at_unix_ms)"},
		{SQL: `CREATE TABLE login_collection_sessions_v136_copy (
			token_digest TEXT PRIMARY KEY NOT NULL CHECK(length(token_digest) = 43),
			collection_id TEXT NOT NULL CHECK(length(collection_id) BETWEEN 2 AND 64),
			user_id TEXT NOT NULL CHECK(length(user_id) BETWEEN 1 AND 64),
			created_at_unix_ms INTEGER NOT NULL CHECK(created_at_unix_ms >= 0),
			expires_at_unix_ms INTEGER NOT NULL CHECK(expires_at_unix_ms > created_at_unix_ms),
			auth_method TEXT NOT NULL CHECK(auth_method IN ('password','api_key','provider','webauthn','email_otp')),
			revoked_at_unix_ms INTEGER,
			reauth_until_unix_ms INTEGER NOT NULL DEFAULT 0 CHECK(reauth_until_unix_ms>=0),
			mfa_proof_digest TEXT CHECK(mfa_proof_digest IS NULL OR length(mfa_proof_digest)=43),
			mfa_epoch INTEGER CHECK(mfa_epoch IS NULL OR mfa_epoch>=1),
			mfa_policy_revision INTEGER CHECK(mfa_policy_revision IS NULL OR mfa_policy_revision>=1),
			mfa_authenticated_at_unix_ms INTEGER CHECK(mfa_authenticated_at_unix_ms IS NULL OR mfa_authenticated_at_unix_ms>=0),
			mfa_source TEXT CHECK(mfa_source IS NULL OR mfa_source IN ('webauthn','upstream_provider','totp'))
		) STRICT`},
		{SQL: `INSERT INTO login_collection_sessions_v136_copy (
			token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method,revoked_at_unix_ms,
			reauth_until_unix_ms,mfa_proof_digest,mfa_epoch,mfa_policy_revision,mfa_authenticated_at_unix_ms,mfa_source
		) SELECT
			token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method,revoked_at_unix_ms,
			reauth_until_unix_ms,mfa_proof_digest,mfa_epoch,mfa_policy_revision,mfa_authenticated_at_unix_ms,mfa_source
		FROM login_collection_sessions`},
		{SQL: "DROP INDEX IF EXISTS login_collection_sessions_user"},
		{SQL: "DROP INDEX IF EXISTS login_collection_sessions_expiry"},
		{SQL: "DROP TABLE login_collection_sessions"},
		{SQL: `CREATE TABLE login_collection_sessions (
			token_digest TEXT PRIMARY KEY NOT NULL CHECK(length(token_digest) = 43),
			collection_id TEXT NOT NULL CHECK(length(collection_id) BETWEEN 2 AND 64),
			user_id TEXT NOT NULL CHECK(length(user_id) BETWEEN 1 AND 64),
			created_at_unix_ms INTEGER NOT NULL CHECK(created_at_unix_ms >= 0),
			expires_at_unix_ms INTEGER NOT NULL CHECK(expires_at_unix_ms > created_at_unix_ms),
			auth_method TEXT NOT NULL CHECK(auth_method IN ('password','api_key','provider','webauthn','email_otp')),
			revoked_at_unix_ms INTEGER,
			reauth_until_unix_ms INTEGER NOT NULL DEFAULT 0 CHECK(reauth_until_unix_ms>=0),
			mfa_proof_digest TEXT CHECK(mfa_proof_digest IS NULL OR length(mfa_proof_digest)=43),
			mfa_epoch INTEGER CHECK(mfa_epoch IS NULL OR mfa_epoch>=1),
			mfa_policy_revision INTEGER CHECK(mfa_policy_revision IS NULL OR mfa_policy_revision>=1),
			mfa_authenticated_at_unix_ms INTEGER CHECK(mfa_authenticated_at_unix_ms IS NULL OR mfa_authenticated_at_unix_ms>=0),
			mfa_source TEXT CHECK(mfa_source IS NULL OR mfa_source IN ('webauthn','upstream_provider','totp'))
		) STRICT`},
		{SQL: `INSERT INTO login_collection_sessions (
			token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method,revoked_at_unix_ms,
			reauth_until_unix_ms,mfa_proof_digest,mfa_epoch,mfa_policy_revision,mfa_authenticated_at_unix_ms,mfa_source
		) SELECT
			token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method,revoked_at_unix_ms,
			reauth_until_unix_ms,mfa_proof_digest,mfa_epoch,mfa_policy_revision,mfa_authenticated_at_unix_ms,mfa_source
		FROM login_collection_sessions_v136_copy`},
		{SQL: "DROP TABLE login_collection_sessions_v136_copy"},
		{SQL: "CREATE INDEX login_collection_sessions_user ON login_collection_sessions(collection_id, user_id)"},
		{SQL: "CREATE INDEX login_collection_sessions_expiry ON login_collection_sessions(expires_at_unix_ms)"},
		{SQL: "INSERT INTO goauthy_schema_migrations(version) VALUES(136)"},
	}
	_, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "goauthy-schema-v136", Statements: stmts})
	return err
}
