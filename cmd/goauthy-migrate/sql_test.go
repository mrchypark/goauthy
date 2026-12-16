package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestSQLExportImportVerify(t *testing.T) {
	ctx := context.Background()
	source := migratedSQLStore(t, "logical-source")
	if _, err := storage.Execute(ctx, source, rhiza.ExecuteRequest{
		RequestID: "logical-export-account",
		SQL: `INSERT INTO identity_users
			(subject,username,password_phc,created_at_unix_ms,password_changed_at_unix_ms,password_generation,language)
			VALUES(?,?,?,?,?,?,?)`,
		Args: []any{"subject-1", "alice@example.test", "$argon2id$v=19$m=65536,t=1,p=1$test$hash", int64(1), int64(1), int64(1), "ko"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, source, rhiza.ExecuteRequest{
		RequestID: "logical-export-profile",
		SQL:       `INSERT INTO identity_user_profiles(subject,email,email_verified,user_values_json) VALUES(?,?,?,?)`,
		Args:      []any{"subject-1", "alice@example.test", int64(1), `{"department":"engineering"}`},
	}); err != nil {
		t.Fatal(err)
	}

	var export bytes.Buffer
	if err := exportSQL(ctx, source, &export); err != nil {
		t.Fatal(err)
	}
	var repeat bytes.Buffer
	if err := exportSQL(ctx, source, &repeat); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(export.Bytes(), repeat.Bytes()) {
		t.Fatal("SQL exports are not deterministic")
	}

	target := migratedSQLStore(t, "logical-target")
	if err := importSQL(ctx, target, bytes.NewReader(export.Bytes())); err != nil {
		t.Fatal(err)
	}
	if err := verifySQL(ctx, target, bytes.NewReader(export.Bytes())); err != nil {
		t.Fatal(err)
	}
	if err := verifySQL(ctx, target, strings.NewReader(export.String()+"x")); err == nil {
		t.Fatal("verify accepted a modified export")
	}
	users, err := target.Query(ctx, rhiza.QueryRequest{SQL: `SELECT username,language FROM identity_users WHERE subject='subject-1'`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		t.Fatal(err)
	}
	if len(users.Rows) != 1 || users.Rows[0][0] != "alice@example.test" || users.Rows[0][1] != "ko" {
		t.Fatalf("imported user=%v", users.Rows)
	}
}

func TestSQLImportRejectsInvalidValueType(t *testing.T) {
	ctx := context.Background()
	source := migratedSQLStore(t, "logical-invalid-source")
	if _, err := storage.Execute(ctx, source, rhiza.ExecuteRequest{
		RequestID: "logical-invalid-account",
		SQL:       `INSERT INTO identity_users(subject,username,password_phc) VALUES(?,?,?)`,
		Args:      []any{"subject-invalid", "invalid@example.test", "hash"},
	}); err != nil {
		t.Fatal(err)
	}
	var export bytes.Buffer
	if err := exportSQL(ctx, source, &export); err != nil {
		t.Fatal(err)
	}
	invalid := strings.Replace(export.String(), `"type":"integer","value":0`, `"type":"text","value":"0"`, 1)
	if invalid == export.String() {
		t.Fatal("test export did not include schema integer")
	}
	if err := importSQL(ctx, migratedSQLStore(t, "logical-invalid-target"), strings.NewReader(invalid)); err == nil {
		t.Fatal("import accepted an invalid value type")
	}
}

func migratedSQLStore(t *testing.T, nodeID string) *rhiza.DB {
	t.Helper()
	db, err := rhiza.Open(t.Context(), rhiza.Config{NodeID: nodeID, DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := storage.Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	return db
}
