package logincollection

import (
	"context"
	"testing"

	"github.com/mrchypark/rhiza"
)

func TestAccountCreationRequiresValidatedDefinition(t *testing.T) {
	for _, kind := range []string{"admin", "external", "registration"} {
		for _, replace := range []bool{false, true} {
			name := kind + "/update"
			if replace {
				name = kind + "/recreate"
			}
			t.Run(name, func(t *testing.T) {
				s, ctx := testStore(t)
				definition := emailCollection()
				definition.ProviderIDs = []string{"google"}
				created, err := s.CreateDefinition(ctx, definition, allowAll())
				if err != nil {
					t.Fatal(err)
				}
				base := s.db
				fired := false
				s.db = beforeExecuteDatabase{database: base, beforeExecute: func(ctx context.Context, request rhiza.ExecuteRequest) error {
					if fired {
						return nil
					}
					fired = true
					peer := NewStore(base)
					definition.Fields = []Field{{Name: "handle", Type: "string", Required: true}}
					if replace {
						if err := peer.DeleteDefinition(ctx, "members", created.Revision, allowAll()); err != nil {
							return err
						}
						_, err := peer.CreateDefinition(ctx, definition, allowAll())
						return err
					}
					_, err := peer.UpdateDefinition(ctx, "members", created.Revision, definition, allowAll())
					return err
				}}
				input := RegistrationInput{Identifier: "owner@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Owner"}}
				switch kind {
				case "admin":
					_, err = s.CreateUser(ctx, "members", AdminUserInput{Identifier: input.Identifier, Fields: input.Fields}, allowAll())
				case "external":
					_, key, keyErr := newToken()
					if keyErr != nil {
						t.Fatal(keyErr)
					}
					_, err = s.RegisterExternal(ctx, "members", "google", key, input)
				default:
					_, err = s.Register(ctx, "members", input)
				}
				if err == nil {
					t.Fatal("creation accepted a replaced schema")
				}
				if !fired {
					t.Fatal("schema replacement was not exercised")
				}
				result, err := base.Query(ctx, rhiza.QueryRequest{SQL: "SELECT (SELECT COUNT(*) FROM login_collection_users),(SELECT COUNT(*) FROM login_collection_external_links)", Consistency: rhiza.ConsistencyLinearizable})
				if err != nil || len(result.Rows) != 1 || result.Rows[0][0] != int64(0) || result.Rows[0][1] != int64(0) {
					t.Fatalf("partial creation=%v err=%v", result.Rows, err)
				}
			})
		}
	}
}

func TestEmailSecurityChangeClearsExistingReauthentication(t *testing.T) {
	for _, change := range []string{"address", "verification"} {
		t.Run(change, func(t *testing.T) {
			s, ctx := adminTestCollection(t)
			user, err := s.CreateUser(ctx, "members", AdminUserInput{Identifier: "owner@example.test", EmailVerified: true, Fields: map[string]any{"display_name": "Owner"}}, allowAll())
			if err != nil {
				t.Fatal(err)
			}
			_, digest := adminTestSession(t, s, ctx, user.User)
			if err := s.grantReauth(ctx, "members", user.ID, digest); err != nil {
				t.Fatal(err)
			}
			update := AdminUserUpdate{}
			if change == "address" {
				address := "new@example.test"
				update.Identifier = &address
			} else {
				verified := false
				update.EmailVerified = &verified
			}
			if _, err := s.UpdateUser(ctx, "members", user.ID, update, allowAll()); err != nil {
				t.Fatal(err)
			}
			if s.hasReauth(ctx, "members", user.ID, digest) {
				t.Fatal("security change retained old reauthentication")
			}
		})
	}
}
