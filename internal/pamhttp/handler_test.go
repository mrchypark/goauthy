package pamhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/rbac"
)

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
	h, err := New(token, fakeIdentity{}, fakeRBAC{pam: pam})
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
	if _, err := New("short", fakeIdentity{}, fakeRBAC{}); err == nil {
		t.Fatal("short token accepted")
	}
}
