package logincollection

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func testStore(t *testing.T) (*Store, context.Context) {
	t.Helper()
	ctx := context.Background()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "login-collection-test", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := storage.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	return NewStore(db), ctx
}

func allowAll() func() (string, []any) { return func() (string, []any) { return "1", nil } }

func emailCollection() DefinitionInput {
	return DefinitionInput{
		ID: "members", Name: "Members", Identifier: "email", RegistrationEnabled: true,
		AuthMethods: []string{"password"},
		Fields: []Field{
			{Name: "display_name", Label: "Display name", Type: "string", Required: true, MaxLength: 64},
			{Name: "plan", Label: "Plan", Type: "select", Required: false, Options: []string{"basic", "pro"}},
		},
	}
}

func TestPasswordOnlyCollectionRegistrationLoginAndLogout(t *testing.T) {
	s, ctx := testStore(t)
	if _, err := s.CreateDefinition(ctx, emailCollection(), allowAll()); err != nil {
		t.Fatal(err)
	}
	base := RegistrationInput{Identifier: "Alice@Example.Test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Alice", "plan": "pro"}}
	wrong := base
	wrong.PasswordConfirmation = "X7!different-river"
	if _, err := s.Register(ctx, "members", wrong); !errors.Is(err, ErrInvalid) {
		t.Fatalf("password confirmation error=%v", err)
	}
	user, err := s.Register(ctx, "members", base)
	if err != nil {
		t.Fatal(err)
	}
	if user.Identifier != "alice@example.test" || user.Fields["display_name"] != "Alice" || user.Fields["plan"] != "pro" {
		t.Fatalf("user=%+v", user)
	}
	if _, err := s.Register(ctx, "members", base); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate error=%v", err)
	}
	if _, err := s.Authenticate(ctx, "members", "alice@example.test", "wrong-password"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong password error=%v", err)
	}
	session, err := s.Authenticate(ctx, "members", "ALICE@example.test", "X7!cobalt-river")
	if err != nil || session.Token == "" || session.TokenType != "Bearer" {
		t.Fatalf("session=%+v err=%v", session, err)
	}
	stored, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT token_digest FROM login_collection_sessions WHERE collection_id='members' AND user_id=?`, Args: []any{user.ID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(stored.Rows) != 1 || stored.Rows[0][0] == session.Token || len(stored.Rows[0][0].(string)) != 43 {
		t.Fatalf("stored token digest=%v err=%v", stored.Rows, err)
	}
	password, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT password_phc FROM login_collection_users WHERE id=?`, Args: []any{user.ID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(password.Rows) != 1 || password.Rows[0][0] == "X7!cobalt-river" || !strings.HasPrefix(password.Rows[0][0].(string), "$argon2id$") {
		t.Fatalf("stored password hash=%v err=%v", password.Rows, err)
	}
	loaded, err := s.UserForToken(ctx, "members", session.Token)
	if err != nil || loaded.ID != user.ID {
		t.Fatalf("loaded=%+v err=%v", loaded, err)
	}
	if err := s.RevokeToken(ctx, "members", session.Token); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UserForToken(ctx, "members", session.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked session error=%v", err)
	}
	if _, err := s.Authenticate(ctx, "different", "alice@example.test", "X7!cobalt-river"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("cross collection login error=%v", err)
	}
}

func TestUsernameCollectionFieldsAndDefinitionGuards(t *testing.T) {
	s, ctx := testStore(t)
	def := DefinitionInput{ID: "staff", Name: "Staff", Identifier: "username", RegistrationEnabled: true, AuthMethods: []string{"password"}, Fields: []Field{{Name: "employee_id", Type: "string", Required: true, MaxLength: 32}}}
	created, err := s.CreateDefinition(ctx, def, allowAll())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register(ctx, "staff", RegistrationInput{Identifier: "CaseUser", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"employee_id": "E-1"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register(ctx, "staff", RegistrationInput{Identifier: "second", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing required field error=%v", err)
	}
	if _, err := s.Register(ctx, "staff", RegistrationInput{Identifier: "third", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"unknown": "x"}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown field error=%v", err)
	}
	login, err := s.Authenticate(ctx, "staff", "caseuser", "X7!cobalt-river")
	if err != nil || login.User.Identifier != "caseuser" {
		t.Fatalf("login=%+v err=%v", login, err)
	}
	def.Fields = append(def.Fields, Field{Name: "title", Type: "string", MaxLength: 64})
	if _, err := s.UpdateDefinition(ctx, "staff", created.Revision, def, allowAll()); !errors.Is(err, ErrConflict) {
		t.Fatalf("schema change with users error=%v", err)
	}
	def.Fields = created.Fields
	def.RegistrationEnabled = false
	updated, err := s.UpdateDefinition(ctx, "staff", created.Revision, def, allowAll())
	if err != nil || updated.RegistrationEnabled || updated.Revision != 2 {
		t.Fatalf("updated=%+v err=%v", updated, err)
	}
	if _, err := s.Register(ctx, "staff", RegistrationInput{Identifier: "fourth", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"employee_id": "E-4"}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("disabled registration error=%v", err)
	}
	if err := s.DeleteDefinition(ctx, "staff", updated.Revision, allowAll()); !errors.Is(err, ErrConflict) {
		t.Fatalf("delete with users error=%v", err)
	}
}

func TestLegacyDisabledDefinitionRemainsBlocked(t *testing.T) {
	s, ctx := testStore(t)
	legacyFalse := false
	invalid := emailCollection()
	invalid.ID = "legacy-disabled"
	invalid.LegacyEnabled = &legacyFalse
	if _, err := validateDefinition(invalid, true); !errors.Is(err, ErrInvalid) {
		t.Fatalf("legacy enabled=false error=%v", err)
	}
	created, err := s.CreateDefinition(ctx, emailCollection(), allowAll())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register(ctx, created.ID, RegistrationInput{
		Identifier: "alice@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river",
		Fields: map[string]any{"display_name": "Alice", "plan": "pro"},
	}); err != nil {
		t.Fatal(err)
	}
	session, err := s.Authenticate(ctx, created.ID, "alice@example.test", "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "disable-legacy-user-table", SQL: `UPDATE login_collection_definitions SET enabled=0 WHERE id=?`, Args: []any{created.ID}}); err != nil {
		t.Fatal(err)
	}
	definition, err := s.GetDefinition(ctx, created.ID, allowAll())
	if err != nil || definition.Enabled {
		t.Fatalf("definition=%+v err=%v", definition, err)
	}
	if _, err := s.PublicDefinition(ctx, created.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("public definition error=%v", err)
	}
	if _, err := s.Authenticate(ctx, created.ID, "alice@example.test", "X7!cobalt-river"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("authenticate error=%v", err)
	}
	if _, err := s.Register(ctx, created.ID, RegistrationInput{Identifier: "bob@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Bob", "plan": "basic"}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("register error=%v", err)
	}
	if _, err := s.UserForToken(ctx, created.ID, session.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("session error=%v", err)
	}
	legacyTrue := true
	recovery := emailCollection()
	recovery.LegacyEnabled = &legacyTrue
	updated, err := s.UpdateDefinition(ctx, created.ID, created.Revision, recovery, allowAll())
	if err != nil || !updated.Enabled {
		t.Fatalf("legacy recovery=%+v err=%v", updated, err)
	}
	if _, err := s.PublicDefinition(ctx, created.ID); err != nil {
		t.Fatalf("recovered public definition error=%v", err)
	}
}

func TestDefinitionValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   DefinitionInput
	}{
		{"unsupported auth", DefinitionInput{ID: "bad", Name: "Bad", Identifier: "email", AuthMethods: []string{"oauth2"}}},
		{"duplicate auth", DefinitionInput{ID: "bad", Name: "Bad", Identifier: "email", AuthMethods: []string{"password", "password"}}},
		{"missing identifier", DefinitionInput{ID: "bad", Name: "Bad", AuthMethods: []string{"password"}}},
		{"reserved field", DefinitionInput{ID: "bad", Name: "Bad", Identifier: "email", AuthMethods: []string{"password"}, Fields: []Field{{Name: "password", Type: "string"}}}},
		{"invalid select", DefinitionInput{ID: "bad", Name: "Bad", Identifier: "email", AuthMethods: []string{"password"}, Fields: []Field{{Name: "choice", Type: "select"}}}},
		{"duplicate provider", DefinitionInput{ID: "bad", Name: "Bad", Identifier: "email", AuthMethods: []string{"password"}, ProviderIDs: []string{"google", "google"}}},
		{"invalid provider", DefinitionInput{ID: "bad", Name: "Bad", Identifier: "email", AuthMethods: []string{"password"}, ProviderIDs: []string{"bad provider"}}},
		{"no authentication", DefinitionInput{ID: "bad", Name: "Bad", Identifier: "email"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := validateDefinition(tc.in, true); !errors.Is(err, ErrInvalid) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestProviderOnlyDefinition(t *testing.T) {
	s, ctx := testStore(t)
	def := emailCollection()
	def.AuthMethods = []string{}
	def.ProviderIDs = []string{"google"}
	created, err := s.CreateDefinition(ctx, def, allowAll())
	if err != nil || len(created.AuthMethods) != 0 || len(created.ProviderIDs) != 1 {
		t.Fatalf("created=%+v err=%v", created, err)
	}
	if _, err := s.Register(ctx, "members", RegistrationInput{Identifier: "local@example.test", Fields: map[string]any{"display_name": "Local"}}); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("local registration for provider-only table error=%v", err)
	}
}

func TestDynamicFieldTypes(t *testing.T) {
	fields := []Field{
		{Name: "url", Type: "url", Required: true, MaxLength: 256},
		{Name: "count", Type: "number", Required: true},
		{Name: "enabled", Type: "boolean", Required: true},
		{Name: "started", Type: "date", Required: true},
		{Name: "choice", Type: "select", Required: true, Options: []string{"one", "two"}},
	}
	values, err := validateFieldValues(fields, map[string]any{"url": "https://example.test", "count": float64(3), "enabled": true, "started": "2026-12-09", "choice": "two"})
	if err != nil || len(values) != len(fields) {
		t.Fatalf("values=%v err=%v", values, err)
	}
	for key, value := range map[string]any{"url": "mailto:user@example.test", "count": "3", "enabled": 1, "started": "09/12/2026", "choice": "three"} {
		broken := map[string]any{"url": "https://example.test", "count": float64(3), "enabled": true, "started": "2026-12-09", "choice": "two"}
		broken[key] = value
		if _, err := validateFieldValues(fields, broken); !errors.Is(err, ErrInvalid) {
			t.Fatalf("field %s accepted %v", key, value)
		}
	}
}

func TestPerCollectionPasswordAndAPIKeyMethods(t *testing.T) {
	s, ctx := testStore(t)
	def := emailCollection()
	def.ID = "service"
	def.AuthMethods = []string{"password", "api_key"}
	if _, err := s.CreateDefinition(ctx, def, allowAll()); err != nil {
		t.Fatal(err)
	}
	created, err := s.Register(ctx, "service", RegistrationInput{Identifier: "service@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Service"}})
	if err != nil || created.APIKey == "" {
		t.Fatalf("created=%+v err=%v", created, err)
	}
	passwordSession, err := s.Authenticate(ctx, "service", "service@example.test", "X7!cobalt-river")
	if err != nil || passwordSession.Method != "password" {
		t.Fatalf("password session=%+v err=%v", passwordSession, err)
	}
	apiSession, err := s.AuthenticateAPIKey(ctx, "service", "service@example.test", created.APIKey)
	if err != nil || apiSession.Method != "api_key" || apiSession.User.ID != created.ID {
		t.Fatalf("api session=%+v err=%v", apiSession, err)
	}
	if _, err := s.AuthenticateAPIKey(ctx, "service", "service@example.test", "wrong-key"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong key error=%v", err)
	}
	def.ID = "password-only"
	def.AuthMethods = []string{"password"}
	if _, err := s.CreateDefinition(ctx, def, allowAll()); err != nil {
		t.Fatal(err)
	}
	plain, err := s.Register(ctx, "password-only", RegistrationInput{Identifier: "plain@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Plain"}})
	if err != nil || plain.APIKey != "" {
		t.Fatalf("plain=%+v err=%v", plain, err)
	}
	if _, err := s.AuthenticateAPIKey(ctx, "password-only", "plain@example.test", "any-key"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("disabled API key method error=%v", err)
	}
}

func TestAPIKeyOnlyCollectionRegistrationAndLogin(t *testing.T) {
	s, ctx := testStore(t)
	def := emailCollection()
	def.ID = "devices"
	def.Name = "Devices"
	def.AuthMethods = []string{"api_key"}
	if _, err := s.CreateDefinition(ctx, def, allowAll()); err != nil {
		t.Fatal(err)
	}
	created, err := s.Register(ctx, "devices", RegistrationInput{Identifier: "Device@Example.Test", Fields: map[string]any{"display_name": "Device"}})
	if err != nil || created.APIKey == "" || created.Identifier != "device@example.test" {
		t.Fatalf("created=%+v err=%v", created, err)
	}
	if _, err := s.Authenticate(ctx, "devices", created.Identifier, ""); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("password login for API-key-only table error=%v", err)
	}
	session, err := s.AuthenticateAPIKey(ctx, "devices", created.Identifier, created.APIKey)
	if err != nil || session.Method != "api_key" || session.User.ID != created.ID {
		t.Fatalf("session=%+v err=%v", session, err)
	}
	stored, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT password_phc FROM login_collection_users WHERE id=?`, Args: []any{created.ID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(stored.Rows) != 1 || stored.Rows[0][0] != "!api-key-only" {
		t.Fatalf("stored password placeholder=%v err=%v", stored.Rows, err)
	}
}

func TestListUsersIsScopedToUserTable(t *testing.T) {
	s, ctx := testStore(t)
	members := emailCollection()
	if _, err := s.CreateDefinition(ctx, members, allowAll()); err != nil {
		t.Fatal(err)
	}
	service := emailCollection()
	service.ID = "service"
	service.Name = "Service"
	if _, err := s.CreateDefinition(ctx, service, allowAll()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register(ctx, "members", RegistrationInput{Identifier: "member@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Member"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Register(ctx, "service", RegistrationInput{Identifier: "service@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Service"}}); err != nil {
		t.Fatal(err)
	}
	users, err := s.ListUsers(ctx, "members", allowAll())
	if err != nil || len(users) != 1 || users[0].Identifier != "member@example.test" || users[0].CollectionID != "members" || users[0].APIKey != "" {
		t.Fatalf("users=%+v err=%v", users, err)
	}
}
