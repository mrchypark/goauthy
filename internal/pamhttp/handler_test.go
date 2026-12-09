package pamhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/rbac"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

type fakeDB struct{}

func (fakeDB) Query(context.Context, rhiza.QueryRequest) (rhiza.QueryResponse, error) {
	return rhiza.QueryResponse{}, errors.New("query not used")
}
func (fakeDB) Execute(context.Context, rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	return rhiza.ExecuteResponse{}, errors.New("execute not used")
}

type fakeIdentity struct{}

func (fakeIdentity) Authenticate(_ context.Context, username string, password []byte) (identity.Authentication, error) {
	if username == "alice" && string(password) == "correct" {
		return identity.Authentication{Subject: "user-1"}, nil
	}
	return identity.Authentication{}, identity.ErrInvalidCredentials
}

func (fakeIdentity) AccountProfileBySubject(_ context.Context, subject string) (identity.AccountProfile, error) {
	if subject != "user-1" {
		return identity.AccountProfile{}, identity.ErrInactiveSubject
	}
	return identity.AccountProfile{Subject: subject, Username: "alice", PreferredUsername: "alice", Email: "alice@example.test"}, nil
}

type fakeRBAC struct{ pam bool }

func (f fakeRBAC) ResolvePrincipal(context.Context, string) (rbac.Principal, error) {
	roles := []rbac.Entity{}
	if f.pam {
		roles = append(roles, rbac.Entity{Name: pamRole})
	}
	return rbac.Principal{Roles: roles, Groups: []rbac.Entity{{Name: "team/a"}}}, nil
}

func testHandler(t *testing.T, pam bool) (*Handler, string) {
	t.Helper()
	const token = "0123456789abcdef0123456789abcdef"
	h, err := New(token, "", fakeIdentity{}, fakeRBAC{pam: pam}, fakeDB{})
	if err != nil {
		t.Fatal(err)
	}
	return h, token
}

func request(method, path, body, token string) *http.Request {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	return r
}

func TestPAMLogin(t *testing.T) {
	t.Parallel()
	h, token := testHandler(t, true)
	response := httptest.NewRecorder()
	h.ServeHTTP(response, request(http.MethodPost, "/pam/login", `{"username":"alice","password":"correct"}`, token))
	var payload struct {
		User pamUser `json:"user"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &payload) != nil || payload.User.Name != "alice" || payload.User.Email != "alice@example.test" || len(payload.User.Groups) != 1 {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("login response is cacheable")
	}
}

func TestPAMBoundaries(t *testing.T) {
	t.Parallel()
	h, token := testHandler(t, true)
	for _, tc := range []struct {
		name   string
		req    *http.Request
		status int
	}{
		{"missing token", request(http.MethodGet, "/pam/preflight", "", ""), http.StatusUnauthorized},
		{"wrong token", request(http.MethodGet, "/pam/preflight", "", "ffffffffffffffffffffffffffffffff"), http.StatusUnauthorized},
		{"preflight", request(http.MethodGet, "/pam/preflight", "", token), http.StatusOK},
		{"wrong password", request(http.MethodPost, "/pam/login", `{"username":"alice","password":"wrong"}`, token), http.StatusUnauthorized},
		{"malformed", request(http.MethodPost, "/pam/login", `{"username":"alice"}`, token), http.StatusBadRequest},
		{"unknown field", request(http.MethodPost, "/pam/login", `{"username":"alice","password":"correct","x":1}`, token), http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			h.ServeHTTP(response, tc.req)
			if response.Code != tc.status {
				t.Fatalf("status=%d want=%d body=%s", response.Code, tc.status, response.Body.String())
			}
		})
	}
}

func TestPAMRequiresRole(t *testing.T) {
	t.Parallel()
	h, token := testHandler(t, false)
	response := httptest.NewRecorder()
	h.ServeHTTP(response, request(http.MethodPost, "/pam/login", `{"username":"alice","password":"correct"}`, token))
	if response.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := New("short", "", fakeIdentity{}, fakeRBAC{}, fakeDB{}); err == nil {
		t.Fatal("short token accepted")
	}
}

func TestNSSTokenIsReadOnly(t *testing.T) {
	t.Parallel()
	const pamToken = "0123456789abcdef0123456789abcdef"
	const nssToken = "fedcba9876543210fedcba9876543210"
	h, err := New(pamToken, nssToken, fakeIdentity{}, fakeRBAC{pam: true}, fakeDB{})
	if err != nil {
		t.Fatal(err)
	}
	preflight := httptest.NewRecorder()
	h.ServeHTTP(preflight, request(http.MethodGet, "/pam/preflight", "", nssToken))
	if preflight.Code != http.StatusOK {
		t.Fatalf("nss preflight status=%d", preflight.Code)
	}
	login := httptest.NewRecorder()
	h.ServeHTTP(login, request(http.MethodPost, "/pam/login", `{"username":"alice","password":"correct"}`, nssToken))
	if login.Code != http.StatusUnauthorized {
		t.Fatalf("nss login status=%d", login.Code)
	}
	getent := httptest.NewRecorder()
	h.ServeHTTP(getent, request(http.MethodPost, "/pam/getent", `{"kind":"passwd"}`, nssToken))
	if getent.Code == http.StatusUnauthorized {
		t.Fatal("nss token cannot read getent")
	}
}

func TestPAMGetentStableIDs(t *testing.T) {
	t.Parallel()
	db, err := rhiza.Open(t.Context(), rhiza.Config{NodeID: "pam-getent", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := storage.Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	for i, statement := range []rhiza.SQLStatement{
		{SQL: `INSERT INTO identity_users(subject,username,password_phc,disabled) VALUES('user-1','alice','phc',0)`},
		{SQL: `INSERT INTO identity_authentication_modes(subject,mode,generation,updated_at_unix_ms) VALUES('user-1','password',1,0)`},
		{SQL: `INSERT INTO identity_user_profiles(subject,email,email_verified,preferred_username,given_name,family_name) VALUES('user-1','alice@example.test',1,'alice','Alice','Example')`},
		{SQL: `INSERT INTO rbac_roles(id,name,revision,created_at_unix_ms,updated_at_unix_ms) VALUES('role-pam','goauthy_pam',1,0,0)`},
		{SQL: `INSERT INTO rbac_user_roles(subject,role_id,granted_at_unix_ms) VALUES('user-1','role-pam',0)`},
	} {
		if _, err := storage.Execute(t.Context(), db, rhiza.ExecuteRequest{RequestID: "pam-getent-" + strconv.Itoa(i), Statements: []rhiza.SQLStatement{statement}}); err != nil {
			t.Fatal(err)
		}
	}
	h, token := testHandler(t, true)
	h.db = db
	passwd := httptest.NewRecorder()
	h.ServeHTTP(passwd, request(http.MethodPost, "/pam/getent", `{"kind":"passwd"}`, token))
	var passwdPayload struct {
		Passwd []passwdEntry `json:"passwd"`
	}
	if passwd.Code != http.StatusOK || json.Unmarshal(passwd.Body.Bytes(), &passwdPayload) != nil || len(passwdPayload.Passwd) != 1 || passwdPayload.Passwd[0].UID < 20000 {
		t.Fatalf("passwd status=%d body=%s", passwd.Code, passwd.Body.String())
	}
	firstUID := passwdPayload.Passwd[0].UID
	group := httptest.NewRecorder()
	h.ServeHTTP(group, request(http.MethodPost, "/pam/getent", `{"kind":"group"}`, token))
	var groupPayload struct {
		Group []groupEntry `json:"group"`
	}
	if group.Code != http.StatusOK || json.Unmarshal(group.Body.Bytes(), &groupPayload) != nil || len(groupPayload.Group) != 1 || groupPayload.Group[0].GID < 40000 {
		t.Fatalf("group status=%d body=%s", group.Code, group.Body.String())
	}
	again := httptest.NewRecorder()
	h.ServeHTTP(again, request(http.MethodPost, "/pam/getent", `{"kind":"passwd"}`, token))
	if json.Unmarshal(again.Body.Bytes(), &passwdPayload) != nil || passwdPayload.Passwd[0].UID != firstUID {
		t.Fatalf("unstable uid body=%s", again.Body.String())
	}
}
