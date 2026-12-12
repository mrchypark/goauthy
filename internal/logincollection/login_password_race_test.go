package logincollection

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/credential"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"golang.org/x/crypto/argon2"
)

type loginRaceDB struct {
	database
	hook      func(context.Context, rhiza.ExecuteRequest) error
	queryHook func(context.Context, rhiza.QueryRequest) (bool, error)
	fired     bool
}

func (d *loginRaceDB) Execute(ctx context.Context, request rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	if !d.fired && d.hook != nil {
		d.fired = true
		if err := d.hook(ctx, request); err != nil {
			return rhiza.ExecuteResponse{}, err
		}
	}
	return d.database.Execute(ctx, request)
}

func (d *loginRaceDB) Query(ctx context.Context, request rhiza.QueryRequest) (rhiza.QueryResponse, error) {
	result, err := d.database.Query(ctx, request)
	if err != nil || d.fired || d.queryHook == nil {
		return result, err
	}
	fired, err := d.queryHook(ctx, request)
	if fired {
		d.fired = true
	}
	return result, err
}

func passwordRaceUser(t *testing.T) (*Store, context.Context, User) {
	t.Helper()
	s, ctx := testStore(t)
	if _, err := s.CreateDefinition(ctx, emailCollection(), allowAll()); err != nil {
		t.Fatal(err)
	}
	user, err := s.Register(ctx, "members", RegistrationInput{
		Identifier: "member@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river",
		Fields: map[string]any{"display_name": "Member"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, ctx, user
}

func sessionCount(t *testing.T, ctx context.Context, db database, userID string) int64 {
	t.Helper()
	result, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT COUNT(*) FROM login_collection_sessions WHERE collection_id='members' AND user_id=?`, Args: []any{userID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
		t.Fatalf("session count=%v err=%v", result.Rows, err)
	}
	count, ok := result.Rows[0][0].(int64)
	if !ok {
		t.Fatalf("session count type=%T", result.Rows[0][0])
	}
	return count
}

func TestAuthenticateRejectsSessionAfterPasswordChanges(t *testing.T) {
	s, ctx, user := passwordRaceUser(t)
	base := s.db
	updated, err := credential.Hash([]byte("Y8!copper-river"))
	if err != nil {
		t.Fatal(err)
	}
	s.db = &loginRaceDB{database: base, hook: func(ctx context.Context, request rhiza.ExecuteRequest) error {
		if !strings.HasPrefix(request.RequestID, "login-collection-session-create-") {
			return nil
		}
		_, err := storage.Execute(ctx, base, rhiza.ExecuteRequest{RequestID: "test-login-password-change", SQL: `UPDATE login_collection_users SET password_phc=? WHERE id=? AND collection_id=?`, Args: []any{updated, user.ID, "members"}})
		return err
	}}

	if _, err := s.Authenticate(ctx, "members", user.Identifier, "X7!cobalt-river"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("authenticate error=%v", err)
	}
	if got := sessionCount(t, ctx, base, user.ID); got != 0 {
		t.Fatalf("sessions=%d want=0", got)
	}
}

func TestAuthenticateRejectsSessionAfterAccountOrTableStateChanges(t *testing.T) {
	for _, tc := range []struct {
		name string
		sql  string
		args []any
	}{
		{"account disabled", `UPDATE login_collection_users SET disabled=1 WHERE id=? AND collection_id=?`, nil},
		{"table disabled", `UPDATE login_collection_definitions SET enabled=0 WHERE id=?`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, ctx, user := passwordRaceUser(t)
			base := s.db
			tc := tc
			s.db = &loginRaceDB{database: base, hook: func(ctx context.Context, request rhiza.ExecuteRequest) error {
				if !strings.HasPrefix(request.RequestID, "login-collection-session-create-") {
					return nil
				}
				args := tc.args
				if tc.name == "account disabled" {
					args = []any{user.ID, "members"}
				} else {
					args = []any{"members"}
				}
				_, err := storage.Execute(ctx, base, rhiza.ExecuteRequest{RequestID: "test-login-" + strings.ReplaceAll(tc.name, " ", "-"), SQL: tc.sql, Args: args})
				return err
			}}

			if _, err := s.Authenticate(ctx, "members", user.Identifier, "X7!cobalt-river"); !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("authenticate error=%v", err)
			}
			if got := sessionCount(t, ctx, base, user.ID); got != 0 {
				t.Fatalf("sessions=%d want=0", got)
			}
		})
	}
}

func TestAuthenticateAPIKeyRejectsSessionAfterAPIKeyPolicyChanges(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(context.Context, database, User) error
	}{
		{
			name: "key digest replaced",
			mutate: func(ctx context.Context, db database, user User) error {
				_, digest, err := newToken()
				if err != nil {
					return err
				}
				_, err = storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "test-api-key-digest-change", SQL: `UPDATE login_collection_users SET api_key_digest=? WHERE id=? AND collection_id=?`, Args: []any{digest, user.ID, "members"}})
				return err
			},
		},
		{
			name: "method removed",
			mutate: func(ctx context.Context, db database, _ User) error {
				_, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "test-api-key-method-remove", SQL: `UPDATE login_collection_definitions SET auth_methods_json='["password"]' WHERE id=?`, Args: []any{"members"}})
				return err
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, ctx := testStore(t)
			definition := emailCollection()
			definition.AuthMethods = []string{"password", "api_key"}
			if _, err := s.CreateDefinition(ctx, definition, allowAll()); err != nil {
				t.Fatal(err)
			}
			user, err := s.Register(ctx, "members", RegistrationInput{Identifier: "member@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Member"}})
			if err != nil {
				t.Fatal(err)
			}
			base := s.db
			interposed := false
			s.db = &loginRaceDB{database: base, hook: func(ctx context.Context, request rhiza.ExecuteRequest) error {
				if !strings.HasPrefix(request.RequestID, "login-collection-session-create-") {
					return nil
				}
				interposed = true
				return tc.mutate(ctx, base, user)
			}}

			if _, err := s.AuthenticateAPIKey(ctx, "members", user.Identifier, user.APIKey); !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("authenticate error=%v", err)
			}
			if !interposed {
				t.Fatal("session creation was not interposed")
			}
			if got := sessionCount(t, ctx, base, user.ID); got != 0 {
				t.Fatalf("sessions=%d want=0", got)
			}
		})
	}
}

func TestPasswordUpgradeDoesNotOverwriteConcurrentPasswordChange(t *testing.T) {
	s, ctx, user := passwordRaceUser(t)
	legacy := legacyPasswordPHC(t, "X7!cobalt-river")
	valid, upgrade, err := credential.VerifyOrDummyContext(ctx, []byte("X7!cobalt-river"), legacy)
	if err != nil || !valid || !upgrade {
		t.Fatalf("legacy password valid=%t upgrade=%t err=%v", valid, upgrade, err)
	}
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "test-legacy-password", SQL: `UPDATE login_collection_users SET password_phc=? WHERE id=?`, Args: []any{legacy, user.ID}}); err != nil {
		t.Fatal(err)
	}
	replacement, err := credential.Hash([]byte("Y8!copper-river"))
	if err != nil {
		t.Fatal(err)
	}
	base := s.db
	interleaved := false
	s.db = &loginRaceDB{database: base, queryHook: func(ctx context.Context, request rhiza.QueryRequest) (bool, error) {
		if !strings.Contains(request.SQL, "SELECT u.id,u.collection_id,u.identifier,u.password_phc") {
			return false, nil
		}
		interleaved = true
		result, err := storage.Execute(ctx, base, rhiza.ExecuteRequest{RequestID: "test-concurrent-password-change", SQL: `UPDATE login_collection_users SET password_phc=? WHERE id=?`, Args: []any{replacement, user.ID}})
		if err != nil {
			return true, err
		}
		if result.RowsAffected != 1 {
			return true, fmt.Errorf("concurrent password change affected %d rows", result.RowsAffected)
		}
		return true, nil
	}}

	if _, err := s.Authenticate(ctx, "members", user.Identifier, "X7!cobalt-river"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("authenticate error=%v", err)
	}
	if !interleaved {
		t.Fatal("password upgrade did not run")
	}
	stored, err := base.Query(ctx, rhiza.QueryRequest{SQL: `SELECT password_phc FROM login_collection_users WHERE id=?`, Args: []any{user.ID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(stored.Rows) != 1 || stored.Rows[0][0] != replacement {
		t.Fatalf("password=%v err=%v", stored.Rows, err)
	}
}

func legacyPasswordPHC(t *testing.T, password string) string {
	t.Helper()
	salt := []byte("legacy-password!")
	key := argon2.IDKey([]byte(password), salt, 1, 8*1024, 1, 32)
	return fmt.Sprintf("$argon2id$v=19$m=8192,t=1,p=1$%s$%s", base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}
