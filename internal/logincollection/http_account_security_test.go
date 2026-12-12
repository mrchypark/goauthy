package logincollection

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestSelfSessionRevocationRejectsRevokedRequesterAtCommit(t *testing.T) {
	for _, test := range []struct {
		name     string
		handle   func(*Handler, http.ResponseWriter, *http.Request)
		request  func(string, string) *http.Request
		status   int
		location string
	}{
		{
			name:   "API single session",
			handle: (*Handler).SessionAPI,
			request: func(token, target string) *http.Request {
				r := httptest.NewRequest(http.MethodDelete, "https://id.example.test/auth/v1/user-tables/members/sessions/"+target, nil)
				r.Header.Set("Authorization", "Bearer "+token)
				r.SetPathValue("collection", "members")
				r.SetPathValue("session_id", target)
				return r
			},
			status: http.StatusServiceUnavailable,
		},
		{
			name:   "API all other sessions",
			handle: (*Handler).SessionsAPI,
			request: func(token, _ string) *http.Request {
				r := httptest.NewRequest(http.MethodDelete, "https://id.example.test/auth/v1/user-tables/members/sessions", nil)
				r.Header.Set("Authorization", "Bearer "+token)
				r.SetPathValue("collection", "members")
				return r
			},
			status: http.StatusServiceUnavailable,
		},
		{
			name:   "account page",
			handle: (*Handler).RevokeSessionPage,
			request: func(token, target string) *http.Request {
				csrf := strings.Repeat("c", 43)
				r := httptest.NewRequest(http.MethodPost, "https://id.example.test/auth/user-tables/members/account/sessions/"+target, strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.AddCookie(&http.Cookie{Name: "goauthy_lc_session_members", Value: token})
				r.AddCookie(&http.Cookie{Name: "goauthy_login_collection_csrf_members", Value: csrf})
				r.SetPathValue("collection", "members")
				r.SetPathValue("session_id", target)
				return r
			},
			status:   http.StatusSeeOther,
			location: "/auth/user-tables/members/account?error=sessions",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			store, handler, _, ctx := testHandler(t)
			store.now = func() time.Time { return time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC) }
			user, err := store.CreateUser(ctx, "members", AdminUserInput{Identifier: "race@example.test", Fields: map[string]any{"display_name": "Race"}}, allowAll())
			if err != nil {
				t.Fatal(err)
			}
			requesterToken, requesterDigest := adminTestSession(t, store, ctx, user.User)
			_, targetDigest := adminTestSession(t, store, ctx, user.User)
			_, sid, err := newToken()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := storage.Execute(ctx, store.db, rhiza.ExecuteRequest{RequestID: "seed-self-session-revocation-race", Statements: []rhiza.SQLStatement{
				{SQL: `INSERT INTO user_table_oidc_sessions(sid,client_id,table_id,user_id,source_session_digest,expires_at_unix_ms) VALUES(?,?,?,?,?,?)`, Args: []any{sid, "client", "members", user.ID, targetDigest, store.now().Add(time.Hour).UnixMilli()}},
				{SQL: `INSERT INTO oidc_session_clients(sid,client_id,logout_uri,allow_private,allow_http,created_at_unix_ms) VALUES(?,?,?,0,0,?)`, Args: []any{sid, "client", "https://rp.example.test/logout", store.now().UnixMilli()}},
			}}); err != nil {
				t.Fatal(err)
			}
			base := store.db
			intercepted := false
			store.db = beforeExecuteDatabase{database: base, beforeExecute: func(ctx context.Context, request rhiza.ExecuteRequest) error {
				if intercepted || !strings.HasPrefix(request.RequestID, "login-collection-session-admin-revoke") {
					return nil
				}
				intercepted = true
				_, err := storage.Execute(ctx, base, rhiza.ExecuteRequest{RequestID: "revoke-requester-before-" + request.RequestID, SQL: "UPDATE login_collection_sessions SET revoked_at_unix_ms=? WHERE token_digest=?", Args: []any{store.now().UnixMilli(), requesterDigest}})
				return err
			}}

			response := httptest.NewRecorder()
			test.handle(handler, response, test.request(requesterToken, targetDigest))
			if response.Code != test.status || response.Header().Get("Location") != test.location {
				t.Fatalf("status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
			}
			if !intercepted {
				t.Fatal("revocation transaction was not intercepted")
			}
			result, err := base.Query(ctx, rhiza.QueryRequest{SQL: `SELECT
				(SELECT COUNT(*) FROM login_collection_sessions WHERE token_digest=? AND revoked_at_unix_ms IS NULL),
				(SELECT COUNT(*) FROM user_table_oidc_sessions WHERE sid=? AND revoked_at_unix_ms IS NULL),
				(SELECT COUNT(*) FROM oidc_backchannel_deliveries)`, Args: []any{targetDigest, sid}, Consistency: rhiza.ConsistencyLinearizable})
			if err != nil || len(result.Rows) != 1 || fmt.Sprint(result.Rows[0]) != "[1 1 0]" {
				t.Fatalf("target session, OIDC session, or outbox changed: rows=%v err=%v", result.Rows, err)
			}
		})
	}
}
