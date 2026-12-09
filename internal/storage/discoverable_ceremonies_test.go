package storage

import (
	"context"
	"strings"
	"testing"

	"github.com/mrchypark/rhiza"
)

func TestSchemaV119AllowsDiscoverableCeremoniesAndPreservesRows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "migration-v119", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	digest := strings.Repeat("a", 43)
	session := strings.Repeat("b", 43)
	if _, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "v119-preflight", Statements: []rhiza.SQLStatement{
		{SQL: `CREATE TABLE goauthy_schema_migrations (version INTEGER PRIMARY KEY) STRICT`},
		{SQL: `CREATE TABLE identity_webauthn_ceremonies (
			code_digest TEXT PRIMARY KEY NOT NULL CHECK (length(code_digest) = 43),
			purpose TEXT NOT NULL CHECK (purpose IN ('register', 'login')),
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
				(purpose = 'login' AND interaction_digest IS NOT NULL AND passkey_name IS NULL))
		) STRICT`},
		{SQL: `INSERT INTO identity_webauthn_ceremonies (code_digest,purpose,subject,session_digest,interaction_digest,passkey_name,session_json,expires_at_unix_ms) VALUES (?,?,?,?,?,?,?,?)`, Args: []any{digest, "login", "subject", session, strings.Repeat("c", 43), nil, `{"state":true}`, int64(4102444800000)}},
	}}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := migrateDiscoverableCeremonies(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	row, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT purpose,subject,session_json FROM identity_webauthn_ceremonies WHERE code_digest=?`, Args: []any{digest}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(row.Rows) != 1 || row.Rows[0][0] != "login" || row.Rows[0][1] != "subject" || row.Rows[0][2] != `{"state":true}` {
		t.Fatalf("preserved row=%v err=%v", row.Rows, err)
	}
	if _, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "v119-discoverable-row", SQL: `INSERT INTO identity_webauthn_ceremonies (code_digest,purpose,subject,session_digest,interaction_digest,session_json,expires_at_unix_ms) VALUES (?,?,?,?,?,?,?)`, Args: []any{strings.Repeat("d", 43), "discoverable", "", session, strings.Repeat("e", 43), `{}`, int64(4102444800000)}}); err != nil {
		t.Fatalf("discoverable row: %v", err)
	}
	if _, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "v119-invalid-purpose", SQL: `INSERT INTO identity_webauthn_ceremonies (code_digest,purpose,subject,session_digest,interaction_digest,session_json,expires_at_unix_ms) VALUES (?,?,?,?,?,?,?)`, Args: []any{strings.Repeat("f", 43), "bogus", "", session, strings.Repeat("g", 43), `{}`, int64(4102444800000)}}); err == nil {
		t.Fatal("invalid purpose was accepted")
	}
	marker, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT version FROM goauthy_schema_migrations WHERE version=119`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(marker.Rows) != 1 {
		t.Fatalf("schema marker=%v err=%v", marker.Rows, err)
	}
}
