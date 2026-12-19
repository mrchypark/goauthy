package rbac

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/logincollection"
	"github.com/mrchypark/rhiza"
)

func TestUserTableUserMFAAdminHTTP(t *testing.T) {
	h, store, cookie, csrf := membershipHTTPFixture(t)
	login := logincollection.NewStore(store.db)
	if err := h.BindLoginCollections(login); err != nil {
		t.Fatal(err)
	}
	create := authCollectionRequest(http.MethodPost, "/auth/v1/user-tables", `{"id":"members","name":"Members","identifier":"email","registration_enabled":false,"auth_methods":["password"],"provider_ids":[],"fields":[]}`, cookie, csrf)
	created := httptest.NewRecorder()
	h.LoginCollections(created, create)
	if created.Code != http.StatusCreated {
		t.Fatalf("table create=%d body=%s", created.Code, created.Body.String())
	}
	user, err := login.CreateUser(t.Context(), "members", logincollection.AdminUserInput{Identifier: "member@example.test", Password: "X7!cobalt-river"}, allowTableRBAC)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := login.Authenticate(t.Context(), "members", user.Identifier, "X7!cobalt-river"); err != nil {
		t.Fatal(err)
	}
	paths := map[string]string{"collection_id": "members", "user_id": user.ID}
	get := authCollectionRequestWithPath(http.MethodGet, "/auth/v1/user-tables/members/users/"+user.ID+"/mfa", "", cookie, "", paths)
	getRes := httptest.NewRecorder()
	h.UserTableUserMFA(getRes, get)
	if getRes.Code != http.StatusOK || !strings.Contains(getRes.Body.String(), `"factors":[]`) {
		t.Fatalf("mfa get=%d %s", getRes.Code, getRes.Body.String())
	}
	noCSRF := authCollectionRequestWithPath(http.MethodPost, "/auth/v1/user-tables/members/users/"+user.ID+"/mfa/reset", "", cookie, "", paths)
	noCSRFRes := httptest.NewRecorder()
	h.UserTableUserMFAReset(noCSRFRes, noCSRF)
	if noCSRFRes.Code != http.StatusUnauthorized {
		t.Fatalf("reset missing csrf=%d", noCSRFRes.Code)
	}
	reset := authCollectionRequestWithPath(http.MethodPost, "/auth/v1/user-tables/members/users/"+user.ID+"/mfa/reset", "", cookie, csrf, paths)
	resetRes := httptest.NewRecorder()
	h.UserTableUserMFAReset(resetRes, reset)
	if resetRes.Code != http.StatusOK || !strings.Contains(resetRes.Body.String(), `"ever_enrolled":true`) || !strings.Contains(resetRes.Body.String(), `"recovery_until"`) {
		t.Fatalf("reset=%d %s", resetRes.Code, resetRes.Body.String())
	}
	result, err := store.db.Query(t.Context(), rhiza.QueryRequest{SQL: `SELECT COUNT(*) FROM login_collection_sessions WHERE collection_id=? AND user_id=? AND revoked_at_unix_ms IS NULL`, Args: []any{"members", user.ID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 1 || result.Rows[0][0] != int64(0) {
		t.Fatalf("active sessions=%v err=%v", result.Rows, err)
	}
	serviceRole, err := store.CreateUserTableRole(t.Context(), "members", AdminRole, nil, allowTableRBAC)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PatchUserTablePrincipal(t.Context(), "members", user.ID, []string{serviceRole.Name}, nil, true, false, allowTableRBAC); err != nil {
		t.Fatal(err)
	}
	insertActive(t, store.db, user.ID)
	issued, err := h.browser.CreateSession(t.Context(), user.ID, "pwd", time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC), "")
	if err != nil {
		t.Fatal(err)
	}
	serviceCookie, err := browser.SessionCookie(h.issuer, issued.Token, issued.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	serviceRead := httptest.NewRequest(http.MethodGet, "/auth/v1/user-tables/members/users/"+user.ID+"/mfa", nil)
	serviceRead.SetPathValue("collection_id", "members")
	serviceRead.SetPathValue("user_id", user.ID)
	serviceRead.AddCookie(serviceCookie)
	serviceReadRes := httptest.NewRecorder()
	h.UserTableUserMFA(serviceReadRes, serviceRead)
	if serviceReadRes.Code != http.StatusUnauthorized {
		t.Fatalf("service user elevated MFA admin endpoint: %d", serviceReadRes.Code)
	}
}
