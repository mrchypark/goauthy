package clients

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func testStore(t *testing.T, reserved ...string) (*Store, context.Context) {
	t.Helper()
	ctx := context.Background()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "managed-client-test", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := storage.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "managed-client-test-barrier", SQL: `INSERT INTO master_key_retirement_barrier(barrier_id,epoch,old_key_id,replacement_key_id,membership_digest,state,prepared_at_unix_ms) VALUES (1,1,'old','master',?, 'prepared',1)`, Args: []any{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}); err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "master"), []byte(base64.RawURLEncoding.EncodeToString(key)), 0o600); err != nil {
		t.Fatal(err)
	}
	kr, err := oidc.LoadKeyring(d, "master")
	if err != nil {
		t.Fatal(err)
	}
	return NewStore(db, kr, reserved...), ctx
}

func auth() func() (string, []any)   { return func() (string, []any) { return "1", nil } }
func denied() func() (string, []any) { return func() (string, []any) { return "0", nil } }
func newClient(conf bool) NewRequest {
	return NewRequest{ID: "managed-test-client", Confidential: conf, RedirectURIs: []string{"https://example.test/callback"}}
}
func updateOf(c Client, conf, enabled bool) UpdateRequest {
	return UpdateRequest{Name: c.Name, Confidential: conf, RedirectURIs: c.RedirectURIs, Enabled: enabled, Scopes: c.Scopes, DefaultScopes: c.DefaultScopes, GrantTypes: c.GrantTypes}
}

func TestStoreCRUDSecretTransitionsAndGuards(t *testing.T) {
	s, ctx := testStore(t, "bootstrap")
	c, err := s.CreateWithGuard(ctx, newClient(true), auth())
	if err != nil {
		t.Fatal(err)
	}
	secret, err := s.ReadSecretWithGuard(ctx, c.ID, auth())
	if err != nil {
		t.Fatal(err)
	}
	if secret == "" || len(c.SecretHash) == 0 {
		t.Fatal("confidential secret missing")
	}
	name := "renamed"
	u := updateOf(c, true, true)
	u.Name = &name
	changed, err := s.UpdateWithGuard(ctx, c.ID, c.Revision, u, auth())
	if err != nil {
		t.Fatal(err)
	}
	secret2, err := s.ReadSecretWithGuard(ctx, c.ID, auth())
	if err != nil || secret2 != secret {
		t.Fatalf("name update changed secret: %v", err)
	}
	if _, err := s.UpdateWithGuard(ctx, c.ID, c.Revision, u, auth()); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale update=%v", err)
	}
	if _, err := s.GetWithGuard(ctx, c.ID, denied()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("guarded read=%v", err)
	}
	rotatedClient, err := s.RotateSecretWithGuard(ctx, c.ID, changed.Revision, auth())
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := s.ReadSecretWithGuard(ctx, c.ID, auth())
	if err != nil || rotated == secret {
		t.Fatalf("rotation secret=%q err=%v", rotated, err)
	}
	public, err := s.UpdateWithGuard(ctx, c.ID, rotatedClient.Revision, updateOf(changed, false, true), auth())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadSecretWithGuard(ctx, public.ID, auth()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("public secret=%v", err)
	}
	if err := s.DeleteWithGuard(ctx, public.ID, public.Revision, denied()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("guarded delete=%v", err)
	}
	if err := s.DeleteWithGuard(ctx, public.ID, public.Revision, auth()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetWithGuard(ctx, public.ID, auth()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted get=%v", err)
	}
	if _, err := s.CreateWithGuard(ctx, newClient(false), auth()); err == nil {
		t.Fatal("deleted ID reused")
	}
}

func TestStoreBootstrapIsDurable(t *testing.T) {
	s, ctx := testStore(t)
	if err := s.EnsureBootstrap(ctx, "bootstrap"); err != nil {
		t.Fatal(err)
	}
	if err := s.EnsureBootstrap(ctx, "bootstrap"); err != nil {
		t.Fatal(err)
	}
	if err := s.EnsureBootstrap(ctx, "other-bootstrap"); !errors.Is(err, ErrReserved) {
		t.Fatalf("changed bootstrap=%v", err)
	}
	if _, err := s.CreateWithGuard(ctx, NewRequest{ID: "bootstrap", RedirectURIs: []string{"https://example.test/callback"}}, auth()); err == nil {
		t.Fatalf("bootstrap create=%v", err)
	}
}

func TestStoreReservesBootstrapAndGlobalBrandIDs(t *testing.T) {
	const bootstrapID, globalBrandID = "bootstrap-client", "goauthy"
	s, ctx := testStore(t, bootstrapID, globalBrandID)
	for _, id := range []string{bootstrapID, globalBrandID} {
		if _, err := s.CreateWithGuard(ctx, NewRequest{ID: id, RedirectURIs: []string{"https://example.test/callback"}}, auth()); !errors.Is(err, ErrReserved) {
			t.Fatalf("reserved client %q error = %v", id, err)
		}
	}
	if _, err := s.CreateWithGuard(ctx, NewRequest{ID: "ordinary-client", RedirectURIs: []string{"https://example.test/callback"}}, auth()); err != nil {
		t.Fatalf("ordinary client error = %v", err)
	}
}

func TestStoreUserTableBindingPolicyAndCommitGuard(t *testing.T) {
	s, ctx := testStore(t)
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "managed-client-user-table-service", SQL: `INSERT INTO login_collection_definitions(id,name,identifier,registration_enabled,auth_methods_json,provider_ids_json,fields_json,revision,enabled,created_at_unix_ms,updated_at_unix_ms,oidc_enabled) VALUES('members','Members','email',0,'["password"]','[]','[]',1,1,0,0,1)`}); err != nil {
		t.Fatal(err)
	}
	browser, err := s.CreateWithGuard(ctx, NewRequest{ID: "browser-client", Confidential: true, RedirectURIs: []string{"https://example.test/callback"}}, auth())
	if err != nil || browser.UserTableID != "_admin" {
		t.Fatalf("default binding=%+v err=%v", browser, err)
	}
	machine, err := s.CreateWithGuard(ctx, NewRequest{ID: "machine-client", Confidential: true, GrantTypes: []string{"client_credentials"}, Scopes: []string{"openid"}, DefaultScopes: []string{"openid"}}, auth())
	if err != nil || machine.UserTableID != "" {
		t.Fatalf("machine binding=%+v err=%v", machine, err)
	}
	if _, err := s.CreateWithGuard(ctx, NewRequest{ID: "interactive-empty", Confidential: true, RedirectURIs: []string{"https://example.test/callback"}, UserTableIDPresent: true}, auth()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("explicit interactive empty binding=%v", err)
	}
	if _, err := s.CreateWithGuard(ctx, NewRequest{ID: "machine-bound", Confidential: true, GrantTypes: []string{"client_credentials"}, Scopes: []string{"openid"}, DefaultScopes: []string{"openid"}, UserTableID: "_admin", UserTableIDPresent: true}, auth()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bound machine client=%v", err)
	}
	if _, err := s.CreateWithGuard(ctx, NewRequest{ID: "missing-mfa-path", Confidential: true, RedirectURIs: []string{"https://example.test/callback"}, ForceMFA: true, UserTableID: "members"}, auth()); !errors.Is(err, ErrConflict) {
		t.Fatalf("forced MFA without a factor path: %v", err)
	}
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "enable-table-passkey-path", SQL: `UPDATE login_collection_definitions SET auth_methods_json='["password","passkey"]' WHERE id='members'`}); err != nil {
		t.Fatal(err)
	}
	prefix := "team/"
	for _, request := range []NewRequest{
		{ID: "service-device-only", GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code", "refresh_token"}, UserTableID: "members"},
		{ID: "service-password-only", Confidential: true, GrantTypes: []string{"password", "refresh_token"}, UserTableID: "members"},
		{ID: "service-exchange-only", Confidential: true, GrantTypes: []string{"urn:ietf:params:oauth:grant-type:token-exchange"}, UserTableID: "members"},
		{ID: "service-groups", Confidential: true, RedirectURIs: []string{"https://example.test/callback"}, RestrictGroupPrefix: &prefix, UserTableID: "members"},
		{ID: "service-password", Confidential: true, RedirectURIs: []string{"https://example.test/callback"}, GrantTypes: []string{"authorization_code", "password"}, UserTableID: "members"},
		{ID: "service-device", Confidential: true, RedirectURIs: []string{"https://example.test/callback"}, GrantTypes: []string{"authorization_code", "urn:ietf:params:oauth:grant-type:device_code"}, UserTableID: "members"},
		{ID: "service-mfa", Confidential: true, RedirectURIs: []string{"https://example.test/callback"}, ForceMFA: true, UserTableID: "members"},
	} {
		if _, err := s.CreateWithGuard(ctx, request, auth()); err != nil {
			t.Fatalf("service policy %+v: %v", request, err)
		}
	}
	update := updateOf(browser, true, true)
	update.UserTableID, update.UserTableIDPresent = "members", true
	bound, err := s.UpdateWithGuard(ctx, browser.ID, browser.Revision, update, auth())
	if err != nil || bound.UserTableID != "members" || bound.Generation == browser.Generation {
		t.Fatalf("binding update=%+v err=%v", bound, err)
	}
	preserve := updateOf(bound, true, true)
	preserved, err := s.UpdateWithGuard(ctx, bound.ID, bound.Revision, preserve, auth())
	if err != nil || preserved.UserTableID != "members" || preserved.Generation != bound.Generation {
		t.Fatalf("old update did not preserve binding=%+v err=%v", preserved, err)
	}
	machineUpdate := updateOf(preserved, true, true)
	machineUpdate.GrantTypes = []string{"client_credentials"}
	machineUpdate.RedirectURIs = nil
	machine, err = s.UpdateWithGuard(ctx, preserved.ID, preserved.Revision, machineUpdate, auth())
	if err != nil || machine.UserTableID != "" {
		t.Fatalf("legacy machine transition=%+v err=%v", machine, err)
	}
	browserUpdate := updateOf(machine, true, true)
	browserUpdate.GrantTypes = []string{"authorization_code"}
	browserUpdate.RedirectURIs = []string{"https://example.test/callback"}
	browser, err = s.UpdateWithGuard(ctx, machine.ID, machine.Revision, browserUpdate, auth())
	if err != nil || browser.UserTableID != "_admin" {
		t.Fatalf("legacy interactive transition=%+v err=%v", browser, err)
	}
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "managed-client-disable-user-table", SQL: `UPDATE login_collection_definitions SET enabled=0 WHERE id='members'`}); err != nil {
		t.Fatal(err)
	}
	update = updateOf(browser, true, true)
	update.UserTableID, update.UserTableIDPresent = "members", true
	if _, err := s.UpdateWithGuard(ctx, browser.ID, browser.Revision, update, auth()); !errors.Is(err, ErrConflict) {
		t.Fatalf("disabled service source update=%v", err)
	}
}

func TestStoreUserTableRebindRotatesGenerationAndRevokesOnlyClientTableSessions(t *testing.T) {
	s, ctx := testStore(t)
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "managed-client-rebind-tables", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO login_collection_definitions(id,name,identifier,registration_enabled,auth_methods_json,provider_ids_json,fields_json,revision,enabled,created_at_unix_ms,updated_at_unix_ms,oidc_enabled) VALUES('members','Members','email',0,'["password"]','[]','[]',1,1,0,0,1)`},
		{SQL: `INSERT INTO login_collection_definitions(id,name,identifier,registration_enabled,auth_methods_json,provider_ids_json,fields_json,revision,enabled,created_at_unix_ms,updated_at_unix_ms,oidc_enabled) VALUES('other','Other','email',0,'["password"]','[]','[]',1,1,0,0,1)`},
	}}); err != nil {
		t.Fatal(err)
	}
	logoutURI := "https://rp.example.test/logout"
	client, err := s.CreateWithGuard(ctx, NewRequest{ID: "rebind-client", Confidential: true, RedirectURIs: []string{"https://rp.example.test/callback"}, BackchannelLogoutURI: &logoutURI, UserTableID: "members"}, auth())
	if err != nil {
		t.Fatal(err)
	}
	sid := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	browserSIDBytes := make([]byte, 32)
	browserSIDBytes[0] = 1
	browserSID := base64.RawURLEncoding.EncodeToString(browserSIDBytes)
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "managed-client-rebind-sessions", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO user_table_oidc_sessions(sid,client_id,table_id,user_id,expires_at_unix_ms) VALUES(?,?, 'members','member-1',9999999999999)`, Args: []any{sid, client.ID}},
		{SQL: `INSERT INTO oidc_session_clients(sid,client_id,logout_uri,allow_private,allow_http,created_at_unix_ms) VALUES(?,?,?,0,0,0)`, Args: []any{sid, client.ID, logoutURI}},
		{SQL: `INSERT INTO browser_sessions(token_digest,subject,created_at_unix_ms,expires_at_unix_ms,last_seen_at_unix_ms) VALUES(?,'global-user',0,9999999999999,0)`, Args: []any{browserSID}},
		{SQL: `INSERT INTO oidc_session_clients(sid,client_id,logout_uri,allow_private,allow_http,created_at_unix_ms) VALUES(?,?,?,0,0,0)`, Args: []any{browserSID, client.ID, logoutURI}},
	}}); err != nil {
		t.Fatal(err)
	}
	update := updateOf(client, true, true)
	update.UserTableID, update.UserTableIDPresent = "other", true
	updated, err := s.UpdateWithGuard(ctx, client.ID, client.Revision, update, auth())
	if err != nil || updated.Generation == client.Generation || updated.UserTableID != "other" {
		t.Fatalf("rebind=%+v err=%v", updated, err)
	}
	rows, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT
		(SELECT COUNT(*) FROM user_table_oidc_sessions WHERE sid=? AND revoked_at_unix_ms IS NOT NULL),
		(SELECT COUNT(*) FROM oidc_backchannel_deliveries WHERE client_id=?),
		(SELECT COUNT(*) FROM browser_sessions WHERE token_digest=? AND revoked_at_unix_ms IS NULL)`, Args: []any{sid, client.ID, browserSID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(rows.Rows) != 1 || len(rows.Rows[0]) != 3 || rows.Rows[0][0] != int64(1) || rows.Rows[0][1] != int64(2) || rows.Rows[0][2] != int64(1) {
		t.Fatalf("rebind state=%v err=%v", rows.Rows, err)
	}
}

func TestStoreAdminToServiceRebindQueuesLogoutWithoutRevokingBrowserSession(t *testing.T) {
	s, ctx := testStore(t)
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "managed-client-admin-rebind-table", SQL: `INSERT INTO login_collection_definitions(id,name,identifier,registration_enabled,auth_methods_json,provider_ids_json,fields_json,revision,enabled,created_at_unix_ms,updated_at_unix_ms,oidc_enabled) VALUES('members','Members','email',0,'["password"]','[]','[]',1,1,0,0,1)`}); err != nil {
		t.Fatal(err)
	}
	logoutURI := "https://rp.example.test/logout"
	client, err := s.CreateWithGuard(ctx, NewRequest{ID: "admin-rebind-client", Confidential: true, RedirectURIs: []string{"https://rp.example.test/callback"}, BackchannelLogoutURI: &logoutURI}, auth())
	if err != nil || client.UserTableID != "_admin" {
		t.Fatalf("admin client=%+v err=%v", client, err)
	}
	sidBytes := make([]byte, 32)
	sidBytes[0] = 2
	sid := base64.RawURLEncoding.EncodeToString(sidBytes)
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "managed-client-admin-rebind-session", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO browser_sessions(token_digest,subject,created_at_unix_ms,expires_at_unix_ms,last_seen_at_unix_ms) VALUES(?,'global-user',0,9999999999999,0)`, Args: []any{sid}},
		{SQL: `INSERT INTO oidc_session_clients(sid,client_id,logout_uri,allow_private,allow_http,created_at_unix_ms) VALUES(?,?,?,0,0,0)`, Args: []any{sid, client.ID, logoutURI}},
	}}); err != nil {
		t.Fatal(err)
	}
	update := updateOf(client, true, true)
	update.UserTableID, update.UserTableIDPresent = "members", true
	updated, err := s.UpdateWithGuard(ctx, client.ID, client.Revision, update, auth())
	if err != nil || updated.Generation == client.Generation || updated.UserTableID != "members" {
		t.Fatalf("admin rebind=%+v err=%v", updated, err)
	}
	rows, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT
		(SELECT COUNT(*) FROM oidc_backchannel_deliveries WHERE client_id=? AND sid=?),
		(SELECT COUNT(*) FROM browser_sessions WHERE token_digest=? AND revoked_at_unix_ms IS NULL)`, Args: []any{client.ID, sid, sid}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(rows.Rows) != 1 || len(rows.Rows[0]) != 2 || rows.Rows[0][0] != int64(1) || rows.Rows[0][1] != int64(1) {
		t.Fatalf("admin rebind state=%v err=%v", rows.Rows, err)
	}
}

func TestStoreRepeatedRebindRequeuesBackchannelDelivery(t *testing.T) {
	for _, test := range []struct {
		name   string
		update string
	}{
		{name: "delivered", update: `delivered_at_unix_ms=1,last_error='done'`},
		{name: "failed", update: `attempts=3,failed_at_unix_ms=1,last_error='failed'`},
		{name: "in flight", update: `attempts=2,lease_token='old-lease',lease_until_unix_ms=9999999999999,last_error='sending'`},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, ctx := testStore(t)
			if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "managed-client-repeat-rebind-table", SQL: `INSERT INTO login_collection_definitions(id,name,identifier,registration_enabled,auth_methods_json,provider_ids_json,fields_json,revision,enabled,created_at_unix_ms,updated_at_unix_ms,oidc_enabled) VALUES('members','Members','email',0,'["password"]','[]','[]',1,1,0,0,1)`}); err != nil {
				t.Fatal(err)
			}
			oldLogoutURI, newLogoutURI := "https://rp.example.test/old-logout", "https://rp.example.test/new-logout"
			client, err := s.CreateWithGuard(ctx, NewRequest{ID: "repeat-rebind-client", Confidential: true, RedirectURIs: []string{"https://rp.example.test/callback"}, BackchannelLogoutURI: &oldLogoutURI}, auth())
			if err != nil {
				t.Fatal(err)
			}
			sidBytes := make([]byte, 32)
			sidBytes[0] = 3
			sid := base64.RawURLEncoding.EncodeToString(sidBytes)
			if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "managed-client-repeat-rebind-session", Statements: []rhiza.SQLStatement{
				{SQL: `INSERT INTO browser_sessions(token_digest,subject,created_at_unix_ms,expires_at_unix_ms,last_seen_at_unix_ms) VALUES(?,'global-user',0,9999999999999,0)`, Args: []any{sid}},
				{SQL: `INSERT INTO oidc_session_clients(sid,client_id,logout_uri,allow_private,allow_http,created_at_unix_ms) VALUES(?,?,?,0,0,0)`, Args: []any{sid, client.ID, oldLogoutURI}},
			}}); err != nil {
				t.Fatal(err)
			}
			toMembers := updateOf(client, true, true)
			toMembers.UserTableID, toMembers.UserTableIDPresent, toMembers.BackchannelLogoutURI = "members", true, &oldLogoutURI
			members, err := s.UpdateWithGuard(ctx, client.ID, client.Revision, toMembers, auth())
			if err != nil {
				t.Fatal(err)
			}
			toAdmin := updateOf(members, true, true)
			toAdmin.UserTableID, toAdmin.UserTableIDPresent, toAdmin.BackchannelLogoutURI = "_admin", true, &oldLogoutURI
			admin, err := s.UpdateWithGuard(ctx, members.ID, members.Revision, toAdmin, auth())
			if err != nil {
				t.Fatal(err)
			}
			before, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT event_id FROM oidc_backchannel_deliveries WHERE sid=? AND client_id=?`, Args: []any{sid, client.ID}, Consistency: rhiza.ConsistencyLinearizable})
			if err != nil || len(before.Rows) != 1 {
				t.Fatalf("pre-final delivery=%#v err=%v", before.Rows, err)
			}
			oldEvent, ok := before.Rows[0][0].(string)
			if !ok || oldEvent == "" {
				t.Fatalf("old event=%#v", before.Rows)
			}
			if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "managed-client-repeat-rebind-state", SQL: `UPDATE oidc_backchannel_deliveries SET ` + test.update + ` WHERE event_id=? AND client_id=?`, Args: []any{oldEvent, client.ID}}); err != nil {
				t.Fatal(err)
			}
			toMembers = updateOf(admin, true, true)
			toMembers.UserTableID, toMembers.UserTableIDPresent, toMembers.BackchannelLogoutURI = "members", true, &newLogoutURI
			updated, err := s.UpdateWithGuard(ctx, admin.ID, admin.Revision, toMembers, auth())
			if err != nil {
				t.Fatal(err)
			}
			row, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT event_id,logout_uri,attempts,lease_token,lease_until_unix_ms,delivered_at_unix_ms,failed_at_unix_ms,last_error FROM oidc_backchannel_deliveries WHERE sid=? AND client_id=?`, Args: []any{sid, client.ID}, Consistency: rhiza.ConsistencyLinearizable})
			if err != nil || len(row.Rows) != 1 {
				t.Fatalf("final delivery=%#v err=%v", row.Rows, err)
			}
			wantEvent := "client-rebind:" + sid + ":" + updated.Generation
			if got := row.Rows[0]; got[0] != wantEvent || got[1] != oldLogoutURI || got[2] != int64(0) || got[3] != nil || got[4] != nil || got[5] != nil || got[6] != nil || got[7] != nil {
				t.Fatalf("final delivery=%#v want event=%q old URI and reset state", got, wantEvent)
			}
			if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "managed-client-repeat-rebind-stale-complete", SQL: `UPDATE oidc_backchannel_deliveries SET delivered_at_unix_ms=2 WHERE event_id=? AND client_id=? AND lease_token='old-lease'`, Args: []any{oldEvent, client.ID}}); err != nil {
				t.Fatal(err)
			}
			state, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT (SELECT COUNT(*) FROM browser_sessions WHERE token_digest=? AND revoked_at_unix_ms IS NULL),(SELECT logout_uri FROM oidc_session_clients WHERE sid=? AND client_id=?),(SELECT delivered_at_unix_ms FROM oidc_backchannel_deliveries WHERE sid=? AND client_id=?)`, Args: []any{sid, sid, client.ID, sid, client.ID}, Consistency: rhiza.ConsistencyLinearizable})
			if err != nil || len(state.Rows) != 1 || len(state.Rows[0]) != 3 || state.Rows[0][0] != int64(1) || state.Rows[0][1] != newLogoutURI || state.Rows[0][2] != nil {
				t.Fatalf("rebind scope state=%#v err=%v", state.Rows, err)
			}
		})
	}
}

func TestStoreRejectsDynamicIDCollisionsBothDirections(t *testing.T) {
	s, ctx := testStore(t)
	_, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "managed-client-dynamic-owner", SQL: `INSERT INTO dynamic_oauth_clients(client_id,secret_hash,registration_token_digest,redirect_uris_json,scopes_json,grant_types_json,response_types_json,audiences_json,token_endpoint_auth_method,name,created_at_unix_ms) VALUES ('dynamic-owned',NULL,'token-dynamic-owned','[]','[]','[]','[]','[]','none','dynamic',1)`})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateWithGuard(ctx, NewRequest{ID: "dynamic-owned", RedirectURIs: []string{"https://example.test/callback"}}, auth()); err == nil {
		t.Fatal("managed client shadowed dynamic client")
	}
	c, err := s.CreateWithGuard(ctx, NewRequest{ID: "managed-owned", RedirectURIs: []string{"https://example.test/callback"}}, auth())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "managed-client-dynamic-shadow", SQL: `INSERT INTO dynamic_oauth_clients(client_id,secret_hash,registration_token_digest,redirect_uris_json,scopes_json,grant_types_json,response_types_json,audiences_json,token_endpoint_auth_method,name,created_at_unix_ms) VALUES (?,NULL,?,'[]','[]','[]','[]','[]','none','dynamic',1)`, Args: []any{c.ID, "token-shadow"}}); err == nil {
		t.Fatal("dynamic client shadowed managed client")
	}
}

func TestStoreManagedDeviceOnlyPolicy(t *testing.T) {
	s, ctx := testStore(t)
	c, err := s.CreateWithGuard(ctx, NewRequest{ID: "managed-device", Scopes: []string{"goauthy.read"}, DefaultScopes: []string{"goauthy.read"}, GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"}}, auth())
	if err != nil {
		t.Fatal(err)
	}
	if len(c.RedirectURIs) != 0 || len(c.GetResponseTypes()) != 0 || !contains(c.GrantTypes, "urn:ietf:params:oauth:grant-type:device_code") {
		t.Fatalf("device-only client=%+v", c)
	}
	if _, err := s.CreateWithGuard(ctx, NewRequest{ID: "bad-public-machine", Confidential: false, GrantTypes: []string{"client_credentials"}}, auth()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("public client credentials error=%v", err)
	}
	exchange := "urn:ietf:params:oauth:grant-type:token-exchange"
	if _, err := s.CreateWithGuard(ctx, NewRequest{ID: "managed-exchange", Confidential: true, Scopes: []string{"goauthy.read"}, DefaultScopes: []string{"goauthy.read"}, GrantTypes: []string{exchange}}, auth()); err != nil {
		t.Fatalf("confidential token exchange=%v", err)
	}
	if _, err := s.CreateWithGuard(ctx, NewRequest{ID: "bad-public-exchange", Confidential: false, Scopes: []string{"goauthy.read"}, DefaultScopes: []string{"goauthy.read"}, GrantTypes: []string{exchange}}, auth()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("public token exchange error=%v", err)
	}
}

func TestManagedGroupPrefixPersistenceAndSecretRotation(t *testing.T) {
	s, ctx := testStore(t)
	in := newClient(true)
	prefix := " team/"
	in.RestrictGroupPrefix = &prefix
	c, err := s.CreateWithGuard(ctx, in, auth())
	if err != nil {
		t.Fatal(err)
	}
	c, err = s.RotateSecretWithGuard(ctx, c.ID, c.Revision, auth())
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.GetWithGuard(ctx, c.ID, auth())
	if err != nil || got.RestrictGroupPrefix == nil || *got.RestrictGroupPrefix != prefix {
		t.Fatalf("prefix not preserved: %+v %v", got, err)
	}
	u := updateOf(c, true, true)
	invalid := "x"
	u.RestrictGroupPrefix = &invalid
	if _, err := s.UpdateWithGuard(ctx, c.ID, c.Revision, u, auth()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid prefix: %v", err)
	}
	u.RestrictGroupPrefix = nil
	if _, err := s.UpdateWithGuard(ctx, c.ID, c.Revision, u, auth()); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetWithGuard(ctx, c.ID, auth())
	if err != nil || got.RestrictGroupPrefix != nil {
		t.Fatalf("prefix not cleared: %+v %v", got, err)
	}
}

func TestManagedBackchannelURIPersistenceAndSecretRotation(t *testing.T) {
	s, ctx := testStore(t)
	in := newClient(true)
	prefix := "https://rp.example.test/backchannel"
	in.BackchannelLogoutURI = &prefix
	c, err := s.CreateWithGuard(ctx, in, auth())
	if err != nil {
		t.Fatal(err)
	}
	c, err = s.RotateSecretWithGuard(ctx, c.ID, c.Revision, auth())
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.GetWithGuard(ctx, c.ID, auth())
	if err != nil || got.BackchannelLogoutURI == nil || *got.BackchannelLogoutURI != prefix {
		t.Fatalf("prefix not preserved: %+v %v", got, err)
	}
	u := updateOf(c, true, true)
	invalid := "https://rp.example.test/ bad"
	u.BackchannelLogoutURI = &invalid
	if _, err := s.UpdateWithGuard(ctx, c.ID, c.Revision, u, auth()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid prefix: %v", err)
	}
	u.BackchannelLogoutURI = nil
	if _, err := s.UpdateWithGuard(ctx, c.ID, c.Revision, u, auth()); err != nil {
		t.Fatal(err)
	}
	got, err = s.GetWithGuard(ctx, c.ID, auth())
	if err != nil || got.BackchannelLogoutURI != nil {
		t.Fatalf("prefix not cleared: %+v %v", got, err)
	}
}

func TestManagedClientURIPreservesLegacyMetadataAcrossRestart(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "managed-client-uri-test", DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if db != nil {
			_ = db.Close()
		}
	})
	if err := storage.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "managed-client-uri-barrier", SQL: `INSERT INTO master_key_retirement_barrier(barrier_id,epoch,old_key_id,replacement_key_id,membership_digest,state,prepared_at_unix_ms) VALUES (1,1,'old','master',?, 'prepared',1)`, Args: []any{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}); err != nil {
		t.Fatal(err)
	}
	keyDir := t.TempDir()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "master"), []byte(base64.RawURLEncoding.EncodeToString(key)), 0o600); err != nil {
		t.Fatal(err)
	}
	keyring, err := oidc.LoadKeyring(keyDir, "master")
	if err != nil {
		t.Fatal(err)
	}
	s := NewStore(db, keyring)
	c, err := s.CreateWithGuard(ctx, newClient(true), auth())
	if err != nil {
		t.Fatal(err)
	}
	const clientURI = "https://RP.example.test:65535/legacy/path"
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "seed-legacy-client-uri", SQL: `UPDATE managed_oauth_clients SET metadata_json=json_set(metadata_json,'$.client_uri',?) WHERE id=?`, Args: []any{clientURI, c.ID}}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = nil
	db, err = rhiza.Open(ctx, rhiza.Config{NodeID: "managed-client-uri-test", DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	s = NewStore(db, keyring)
	loaded, err := s.GetWithGuard(ctx, c.ID, auth())
	if err != nil || loaded.ClientURI == nil || *loaded.ClientURI != clientURI {
		t.Fatalf("reopened legacy client_uri=%v err=%v", loaded.ClientURI, err)
	}
	updated, err := s.UpdateWithGuard(ctx, loaded.ID, loaded.Revision, updateOf(loaded, true, true), auth())
	if err != nil || updated.ClientURI == nil || *updated.ClientURI != clientURI {
		t.Fatalf("omitted client_uri update=%v err=%v", updated.ClientURI, err)
	}
	rotated, err := s.RotateSecretWithGuard(ctx, updated.ID, updated.Revision, auth())
	if err != nil || rotated.ClientURI == nil || *rotated.ClientURI != clientURI {
		t.Fatalf("rotation client_uri=%v err=%v", rotated.ClientURI, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = nil
	db, err = rhiza.Open(ctx, rhiza.Config{NodeID: "managed-client-uri-test", DataDir: dataDir})
	if err != nil {
		t.Fatal(err)
	}
	got, err := NewStore(db, keyring).GetWithGuard(ctx, c.ID, auth())
	if err != nil || got.ClientURI == nil || *got.ClientURI != clientURI {
		t.Fatalf("final reopened client_uri=%v err=%v", got.ClientURI, err)
	}
}

func TestManagedClientURIValidation(t *testing.T) {
	s, ctx := testStore(t)
	for _, value := range []string{"http://rp.example.test/", "https://user@rp.example.test/", "https://rp.example.test/?x=1", "https://rp.example.test/#fragment", "https://rp.example.test/ bad", "https://rp.example.test:0/", "https://rp.example.test:65536/", ""} {
		in := newClient(false)
		in.ClientURI = &value
		if _, err := s.CreateWithGuard(ctx, in, auth()); !errors.Is(err, ErrInvalid) {
			t.Fatalf("create accepted client_uri %q: %v", value, err)
		}
	}
	in := newClient(false)
	uri := "https://RP.example.test:65535/legacy/path"
	in.ClientURI = &uri
	c, err := s.CreateWithGuard(ctx, in, auth())
	if err != nil {
		t.Fatal(err)
	}
	bad := "https://rp.example.test/?x=1"
	u := updateOf(c, false, true)
	u.ClientURI = &bad
	if _, err := s.UpdateWithGuard(ctx, c.ID, c.Revision, u, auth()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("update accepted invalid client_uri: %v", err)
	}
}

func TestBackchannelURIUpdatesAssociationsAtomically(t *testing.T) {
	s, ctx := testStore(t)
	c, err := s.CreateWithGuard(ctx, newClient(false), auth())
	if err != nil {
		t.Fatal(err)
	}
	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "association-seed", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO oidc_user_clients(subject,client_id,logout_uri,allow_private,allow_http,created_at_unix_ms) VALUES('user',?,'old',0,0,1)`, Args: []any{c.ID}},
		{SQL: `INSERT INTO oidc_session_clients(sid,client_id,logout_uri,allow_private,allow_http,created_at_unix_ms) VALUES('sid',?,'old',0,0,1)`, Args: []any{c.ID}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		for _, table := range []string{"oidc_user_clients", "oidc_session_clients"} {
			q, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT logout_uri FROM " + table + " WHERE client_id=?", Args: []any{c.ID}, Consistency: rhiza.ConsistencyLinearizable})
			if err != nil || len(q.Rows) != 1 || q.Rows[0][0] != want {
				t.Fatalf("association %s: %+v %v", table, q, err)
			}
		}
	}
	uri := "https://new.example.test/logout"
	u := updateOf(c, false, true)
	u.BackchannelLogoutURI = &uri
	if _, err = s.UpdateWithGuard(ctx, c.ID, c.Revision, u, denied()); err == nil {
		t.Fatal("denied update accepted")
	}
	check("old")
	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "sync-failure", SQL: `CREATE TRIGGER reject_uri_sync BEFORE UPDATE ON oidc_session_clients BEGIN SELECT RAISE(ABORT,'sync failed'); END`})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.UpdateWithGuard(ctx, c.ID, c.Revision, u, auth()); err == nil {
		t.Fatal("failed sync committed")
	}
	check("old")
	got, err := s.GetWithGuard(ctx, c.ID, auth())
	if err != nil || got.Revision != c.Revision || got.BackchannelLogoutURI != nil {
		t.Fatal("metadata not rolled back", err)
	}
	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "sync-restore", SQL: `DROP TRIGGER reject_uri_sync`})
	if err != nil {
		t.Fatal(err)
	}
	c, err = s.UpdateWithGuard(ctx, c.ID, c.Revision, u, auth())
	if err != nil {
		t.Fatal(err)
	}
	check(uri)
	u.BackchannelLogoutURI = nil
	if _, err = s.UpdateWithGuard(ctx, c.ID, c.Revision, u, auth()); err != nil {
		t.Fatal(err)
	}
	check("")
}

func TestLookupOAuthClientOwnership(t *testing.T) {
	s, ctx := testStore(t)
	in := newClient(false)
	if c, err := s.LookupOAuthClient(ctx, in.ID); err != nil || c != nil {
		t.Fatal("unknown client should allow registry fallback")
	}
	c, err := s.CreateWithGuard(ctx, in, auth())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := s.LookupOAuthClient(ctx, c.ID); err != nil || got == nil || got.Generation != c.Generation {
		t.Fatal("enabled client missing")
	}
	c, err = s.UpdateWithGuard(ctx, c.ID, c.Revision, updateOf(c, false, false), auth())
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"disabled", "deleted"} {
		if state == "deleted" {
			if err := s.DeleteWithGuard(ctx, c.ID, c.Revision, auth()); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := s.LookupOAuthClient(ctx, c.ID); err == nil || got != nil {
			t.Fatalf("%s client must block fallback", state)
		}
	}
}
