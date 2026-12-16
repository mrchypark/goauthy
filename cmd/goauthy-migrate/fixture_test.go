package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/mrchypark/goauthy/internal/oidc"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/mrchypark/goauthy/internal/credential"
	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

const (
	fixtureSubject  = "logical-migration-user"
	fixtureUsername = "logical@example.test"
	fixturePassword = "SyntheticFixturePassword1!"
)

// TestLogicalMigrationFixture is invoked by scripts/test-logical-migration.sh
// from binaries compiled with both supported Rhiza versions.
func TestLogicalMigrationFixture(t *testing.T) {
	if os.Getenv("GOAUTHY_LOGICAL_MIGRATION_FIXTURE_PHASE") == "" {
		t.Skip("set GOAUTHY_LOGICAL_MIGRATION_FIXTURE_PHASE to run the release fixture")
	}
	ctx := t.Context()
	cfg, err := migrationConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Local || cfg.ObjStoreProvider != rhiza.ObjectStoreProviderFilesystem {
		t.Fatalf("fixture requires standalone-local filesystem storage: %+v", cfg)
	}

	switch os.Getenv("GOAUTHY_LOGICAL_MIGRATION_FIXTURE_PHASE") {
	case "seed":
		if _, err := os.Stat(cfg.DataDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("seed DataDir must not exist: %v", err)
		}
		writeAgeKeyPair(t)
		seedFixture(t, ctx, cfg)
	case "verify":
		verifyFixture(t, ctx, cfg)
	case "reject-format":
		db, err := rhiza.Open(ctx, cfg)
		if err == nil {
			db.Close()
			t.Fatal("format 3 opened format 2 archive")
		}
		if !strings.Contains(err.Error(), "invalid Local archive binding") {
			t.Fatalf("unexpected format refusal: %v", err)
		}
	case "reject-binding":
		rejectInvalidLocalBinding(t, ctx, cfg)
	default:
		t.Fatal("GOAUTHY_LOGICAL_MIGRATION_FIXTURE_PHASE must be seed, verify, or reject-binding")
	}
}

func writeAgeKeyPair(t *testing.T) {
	t.Helper()
	dir := os.Getenv("GOAUTHY_LOGICAL_MIGRATION_KEY_DIR")
	if dir == "" {
		t.Fatal("GOAUTHY_LOGICAL_MIGRATION_KEY_DIR is required")
	}
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "identities.txt"), []byte(identity.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "recipients.txt"), []byte(identity.Recipient().String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func seedFixture(t *testing.T, ctx context.Context, cfg rhiza.Config) {
	t.Helper()
	db := openFixtureStore(t, ctx, cfg)
	defer closeFixtureStore(t, db)
	if err := storage.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	ring, err := oidc.LoadKeyring(os.Getenv("GOAUTHY_MASTER_KEY_DIR"), os.Getenv("GOAUTHY_ACTIVE_MASTER_KEY_ID"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oidc.EnsureSigningKey(ctx, db, ring, os.Getenv("GOAUTHY_ISSUER"), time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := storage.EnsureDCRSoftwareStatementTrust(ctx, db, strings.Repeat("A", 43), []string{string(cfg.NodeID)}); err != nil {
		t.Fatal(err)
	}
	store, err := identity.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := credential.Hash([]byte(fixturePassword))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.BootstrapUser(ctx, fixtureSubject, fixtureUsername, credential); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "logical-migration-profile", SQL: `INSERT INTO identity_user_profiles (subject,email,email_verified,preferred_username,given_name,family_name,user_values_json) VALUES (?,?,?,?,?,?,?)`, Args: []any{fixtureSubject, fixtureUsername, int64(1), "logical-user", "Logical", "Migration", `{"fixture":"rhiza-v0.30.3"}`}}); err != nil {
		t.Fatal(err)
	}
	verifyFixtureStore(t, ctx, store)
}

func verifyFixture(t *testing.T, ctx context.Context, cfg rhiza.Config) {
	t.Helper()
	db := openFixtureStore(t, ctx, cfg)
	defer closeFixtureStore(t, db)
	if err := storage.EnsureDCRSoftwareStatementTrust(ctx, db, strings.Repeat("A", 43), []string{string(cfg.NodeID)}); err != nil {
		t.Fatal(err)
	}
	store, err := identity.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	verifyFixtureStore(t, ctx, store)
}

func rejectInvalidLocalBinding(t *testing.T, ctx context.Context, cfg rhiza.Config) {
	t.Helper()
	invalid := cfg
	invalid.NodeID += "-invalid-binding"
	db, err := rhiza.Open(ctx, invalid)
	if err == nil {
		_ = db.Close()
		t.Fatal("v0.30.3 opened a Local archive with a mismatched binding")
	}
}

func verifyFixtureStore(t *testing.T, ctx context.Context, store *identity.Store) {
	t.Helper()
	if auth, err := store.Authenticate(ctx, fixtureUsername, []byte(fixturePassword)); err != nil || auth.Subject != fixtureSubject {
		t.Fatalf("fixture password authentication: auth=%+v err=%v", auth, err)
	}
	if _, err := store.Authenticate(ctx, fixtureUsername, []byte("SyntheticFixtureWrongPassword1!")); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("wrong password err=%v, want invalid credentials", err)
	}
	profile, err := store.AccountProfileBySubject(ctx, fixtureSubject)
	if err != nil {
		t.Fatal(err)
	}
	if profile.Username != fixtureUsername || profile.Email != fixtureUsername || !profile.EmailVerified || profile.PreferredUsername != "logical-user" || profile.GivenName != "Logical" || profile.FamilyName != "Migration" {
		t.Fatalf("fixture profile changed: %+v", profile)
	}
}

func openFixtureStore(t *testing.T, ctx context.Context, cfg rhiza.Config) *rhiza.DB {
	t.Helper()
	db, err := rhiza.Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func closeFixtureStore(t *testing.T, db *rhiza.DB) {
	t.Helper()
	if err := db.Close(); err != nil {
		t.Fatal(fmt.Errorf("close fixture store: %w", err))
	}
}
