package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"bytes"
	"filippo.io/age"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"strings"
)

func TestEncryptedBundle(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	other, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "transfer.age")
	write := func() error {
		return writeBundle(path, []age.Recipient{id.Recipient()}, "keys", func(w io.Writer) error { _, err := io.WriteString(w, "records"); return err })
	}
	if err := write(); err != nil {
		t.Fatal(err)
	}
	if write() == nil {
		t.Fatal("replaced existing bundle")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	check := func(key age.Identity, binding string, data []byte) error {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		return readBundle(f, []age.Identity{key}, fmt.Sprintf("%x", sha256.Sum256(data)), binding, func(r io.Reader) error { _, err := io.Copy(io.Discard, r); return err })
	}
	if err := check(id, "keys", data); err != nil {
		t.Fatal(err)
	}
	if check(other, "keys", data) == nil || check(id, "diff", data) == nil || check(id, "keys", nil) == nil {
		t.Fatal("accepted mismatched key, binding or digest")
	}
	data = data[:len(data)-1]
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if check(id, "keys", data) == nil {
		t.Fatal("accepted truncated ciphertext with matching digest")
	}
}

func TestSessionAndLockPolicy(t *testing.T) {
	ctx := t.Context()
	src := migratedSQLStore(t, "policy-source")
	for id, stmt := range []string{
		"INSERT INTO event_notification_targets(target,level,enabled,generation) VALUES('retired',1,0,1)",
		"UPDATE event_notification_config_generation SET generation=3",
		"INSERT INTO event_notification_targets(target,level,enabled,generation) VALUES('active',1,1,3)",
		"UPDATE claims_catalog SET revision=4 WHERE id=1",
		"INSERT INTO event_log(id,timestamp,level,typ) VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',1,1,'Test')",
		"UPDATE event_log_order SET sequence=42",
		"INSERT INTO browser_sessions(token_digest,subject,created_at_unix_ms,expires_at_unix_ms,last_seen_at_unix_ms) VALUES('temporary-session','fixture',1,9000000000000,1)",
		"INSERT INTO login_account_locks(account_hash,locked_until_unix_ms,reason,created_at_unix_ms) VALUES('retained-lock',9000000000000,'fixture',1)",
	} {
		if _, err := storage.Execute(ctx, src, rhiza.ExecuteRequest{RequestID: fmt.Sprintf("fixture-policy-%d", id), SQL: stmt}); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if err := exportSQL(ctx, src, &buf); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "temporary-session") || !strings.Contains(buf.String(), "retained-lock") {
		t.Fatal("incorrect session or lock policy")
	}
	dst := migratedSQLStore(t, "policy-dst")
	if err := importSQL(ctx, dst, bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatal(err)
	}
	if err := verifySQL(ctx, dst, &buf); err != nil {
		t.Fatal(err)
	}
}
