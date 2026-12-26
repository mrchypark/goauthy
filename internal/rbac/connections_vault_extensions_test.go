package rbac

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/authcollection"
	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/saas"
)

func testVaultKeyring(t *testing.T) *oidc.Keyring {
	t.Helper()
	dir := t.TempDir()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	if err := os.WriteFile(filepath.Join(dir, "k1"), []byte(base64.RawStdEncoding.EncodeToString(key)), 0o600); err != nil {
		t.Fatal(err)
	}
	kr, err := oidc.LoadKeyring(dir, "k1")
	if err != nil {
		t.Fatal(err)
	}
	return kr
}

func TestAuthCollectionsAdminBearerLifecycleAndGuards(t *testing.T) {
	t.Parallel()
	h, store, _, _ := membershipHTTPFixture(t)
	if err := h.BindAuthCollections(authcollection.NewStore(store.db)); err != nil {
		t.Fatal(err)
	}
	memberSession(t, store) // creates non-admin "member" user
	errUnauthorized := errors.New("unauthorized")

	if err := h.BindProviderResourceAuthorizer(func(r *http.Request, scope string) (string, func() (string, []any), error) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch tok {
		case "admin-read":
			if scope != "goauthy.providers.read" {
				return "", nil, errUnauthorized
			}
			return "admin", func() (string, []any) { return "1=1", nil }, nil
		case "admin-write":
			if scope != "goauthy.providers.write" && scope != "goauthy.providers.read" {
				return "", nil, errUnauthorized
			}
			return "admin", func() (string, []any) { return "1=1", nil }, nil
		case "member-write":
			return "member", func() (string, []any) { return "1=1", nil }, nil
		default:
			return "", nil, errUnauthorized
		}
	}); err != nil {
		t.Fatal(err)
	}

	// Non-admin Bearer must be rejected.
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/auth/v1/auth-collections", strings.NewReader(`{"id":"bearer-col","name":"Bearer","auth_method":"api_key","enabled":true,"fields":[]}`))
	r.Header.Set("Authorization", "Bearer member-write")
	h.AuthCollections(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("non-admin bearer status=%d, want 401", w.Code)
	}

	// Mixed Authorization + Cookie must be rejected.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/auth/v1/auth-collections", nil)
	r.Header.Set("Authorization", "Bearer admin-read")
	r.Header.Set("Cookie", "goauthy_session=anything")
	h.AuthCollections(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("mixed bearer+cookie status=%d, want 401", w.Code)
	}

	// Read-only scope must be rejected on POST.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "/auth/v1/auth-collections", strings.NewReader(`{"id":"bearer-col","name":"Bearer","auth_method":"api_key","enabled":true,"fields":[]}`))
	r.Header.Set("Authorization", "Bearer admin-read")
	h.AuthCollections(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("read scope on POST status=%d, want 401", w.Code)
	}

	// Admin Bearer with write scope creates definition.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "/auth/v1/auth-collections", strings.NewReader(`{"id":"bearer-col","name":"Bearer Col","auth_method":"api_key","enabled":true,"fields":[]}`))
	r.Header.Set("Authorization", "Bearer admin-write")
	r.Header.Set("Content-Type", "application/json")
	h.AuthCollections(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("admin bearer POST status=%d body=%s", w.Code, w.Body.String())
	}

	// Admin Bearer with read scope lists definitions.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/auth/v1/auth-collections", nil)
	r.Header.Set("Authorization", "Bearer admin-read")
	h.AuthCollections(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"bearer-col"`) {
		t.Fatalf("admin bearer GET status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestUserResourceConnectionSummaryAndWriteOnlyAPIKey(t *testing.T) {
	// Capture slog output to verify audit logging contains client_id and zero secret bytes.
	var logBuf bytes.Buffer
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, nil)))
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	h, store, adminCookie, adminCSRF := membershipHTTPFixture(t)
	if err := h.BindAuthCollections(authcollection.NewStore(store.db)); err != nil {
		t.Fatal(err)
	}
	memberSession(t, store) // creates "member" user
	credStore, err := saas.NewCredentialStore(store.db, testVaultKeyring(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.BindSaaSCredentials(credStore); err != nil {
		t.Fatal(err)
	}
	errUnauthorized := errors.New("unauthorized")
	if err := h.BindConnectionResourceAuthorizer(func(r *http.Request, scope string) (string, func() (string, []any), error) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if tok == "user-conn-rw" && (scope == "goauthy.connections.read" || scope == "goauthy.connections.write") {
			return "member", func() (string, []any) { return "1=1", nil }, nil
		}
		return "", nil, errUnauthorized
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.BindConnectionSecretAuthorizer(func(r *http.Request, scope string) (string, string, func() (string, []any), error) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if tok == "cli-secret-write" && scope == "goauthy.connections.secret.write" {
			return "member", "first-party-cli", func() (string, []any) { return "1=1", nil }, nil
		}
		return "", "", nil, errUnauthorized
	}); err != nil {
		t.Fatal(err)
	}

	// Create api_key collection as admin.
	w := httptest.NewRecorder()
	h.AuthCollections(w, authCollectionRequest(http.MethodPost, "/auth/v1/auth-collections", `{"id":"ext-keys","name":"External Keys","auth_method":"api_key","enabled":true,"fields":[]}`, adminCookie, adminCSRF))
	if w.Code != http.StatusCreated {
		t.Fatalf("create collection status=%d body=%s", w.Code, w.Body.String())
	}

	// Create draft connection via Bearer.
	w = httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/auth/v1/connections/ext-keys", strings.NewReader(`{"definition_revision":1,"metadata":{}}`))
	r.SetPathValue("collection_id", "ext-keys")
	r.Header.Set("Authorization", "Bearer user-conn-rw")
	r.Header.Set("Content-Type", "application/json")
	h.UserResourceConnections(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("create connection status=%d body=%s", w.Code, w.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("decode created connection: %v %s", err, w.Body.String())
	}

	// #4: GET connection returns draft credential summary.
	getView := func() map[string]any {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/auth/v1/connections/ext-keys/"+created.ID, nil)
		r.SetPathValue("collection_id", "ext-keys")
		r.SetPathValue("connection_id", created.ID)
		r.Header.Set("Authorization", "Bearer user-conn-rw")
		h.UserResourceConnection(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("GET connection status=%d body=%s", w.Code, w.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	v := getView()
	if v["auth_method"] != "api_key" || v["credential_state"] != "draft" {
		t.Fatalf("draft summary=%v", v)
	}

	// #3B Guard: GET on /api-key must return 405 (Write-Only).
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/auth/v1/connections/ext-keys/"+created.ID+"/api-key", nil)
	r.SetPathValue("collection_id", "ext-keys")
	r.SetPathValue("connection_id", created.ID)
	r.Header.Set("Authorization", "Bearer cli-secret-write")
	h.UserResourceConnectionAPIKey(w, r)
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "PUT, DELETE" {
		t.Fatalf("GET /api-key status=%d allow=%q", w.Code, w.Header().Get("Allow"))
	}

	// #3B Guard: ordinary goauthy.connections.write token must be rejected on PUT /api-key.
	secretValue := "sk-super-secret-value-never-log"
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPut, "/auth/v1/connections/ext-keys/"+created.ID+"/api-key", strings.NewReader(`{"api_key":"`+secretValue+`","version":0}`))
	r.SetPathValue("collection_id", "ext-keys")
	r.SetPathValue("connection_id", created.ID)
	r.Header.Set("Authorization", "Bearer user-conn-rw")
	h.UserResourceConnectionAPIKey(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("ordinary write scope on PUT /api-key status=%d, want 401", w.Code)
	}

	// #3B Guard: Cookie header must be rejected on PUT /api-key.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPut, "/auth/v1/connections/ext-keys/"+created.ID+"/api-key", strings.NewReader(`{"api_key":"`+secretValue+`","version":0}`))
	r.SetPathValue("collection_id", "ext-keys")
	r.SetPathValue("connection_id", created.ID)
	r.Header.Set("Authorization", "Bearer cli-secret-write")
	r.Header.Set("Cookie", "goauthy_session=x")
	h.UserResourceConnectionAPIKey(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("cookie on PUT /api-key status=%d, want 401", w.Code)
	}

	// #3B Happy path: PUT /api-key with goauthy.connections.secret.write succeeds and never echoes secret.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPut, "/auth/v1/connections/ext-keys/"+created.ID+"/api-key", strings.NewReader(`{"api_key":"`+secretValue+`","version":0}`))
	r.SetPathValue("collection_id", "ext-keys")
	r.SetPathValue("connection_id", created.ID)
	r.Header.Set("Authorization", "Bearer cli-secret-write")
	r.Header.Set("Content-Type", "application/json")
	h.UserResourceConnectionAPIKey(w, r)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), secretValue) || !strings.Contains(w.Body.String(), `"registered":true`) {
		t.Fatalf("PUT /api-key status=%d body=%s", w.Code, w.Body.String())
	}

	// #4: GET connection now reports credential_state=ready, credential_version=1.
	v = getView()
	if v["credential_state"] != "ready" || v["credential_version"] != float64(1) {
		t.Fatalf("ready summary=%v", v)
	}

	// #3B Guard: stale version CAS must return 409 Conflict.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPut, "/auth/v1/connections/ext-keys/"+created.ID+"/api-key", strings.NewReader(`{"api_key":"rotated-key","version":0}`))
	r.SetPathValue("collection_id", "ext-keys")
	r.SetPathValue("connection_id", created.ID)
	r.Header.Set("Authorization", "Bearer cli-secret-write")
	r.Header.Set("Content-Type", "application/json")
	h.UserResourceConnectionAPIKey(w, r)
	if w.Code != http.StatusConflict {
		t.Fatalf("stale version PUT status=%d, want 409", w.Code)
	}

	// #3B Happy path: DELETE /api-key with version=1 revokes it.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodDelete, "/auth/v1/connections/ext-keys/"+created.ID+"/api-key", strings.NewReader(`{"version":1}`))
	r.SetPathValue("collection_id", "ext-keys")
	r.SetPathValue("connection_id", created.ID)
	r.Header.Set("Authorization", "Bearer cli-secret-write")
	r.Header.Set("Content-Type", "application/json")
	h.UserResourceConnectionAPIKey(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("DELETE /api-key status=%d body=%s", w.Code, w.Body.String())
	}

	// #4: GET connection now reports credential_state=revoked.
	v = getView()
	if v["credential_state"] != "revoked" {
		t.Fatalf("revoked summary=%v", v)
	}

	// Audit log must contain client_id and must NEVER contain the secret value.
	logs := logBuf.String()
	if !strings.Contains(logs, "first-party-cli") || !strings.Contains(logs, "action=put") || !strings.Contains(logs, "action=delete") {
		t.Fatalf("audit logs missing expected metadata: %s", logs)
	}
	if strings.Contains(logs, secretValue) {
		t.Fatalf("audit logs leaked secret value!")
	}
}
