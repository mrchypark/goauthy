package rbac

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/authcollection"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestConnectionManagementConnectionsBearerBoundaryAndProjection(t *testing.T) {
	t.Parallel()
	h, store, _, _ := membershipHTTPFixture(t)
	if err := h.BindAuthCollections(authcollection.NewStore(store.db)); err != nil {
		t.Fatal(err)
	}
	if err := h.BindSaaSCredentials(oauthCredentialHTTPStore(t, store)); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(t.Context(), store.db, rhiza.ExecuteRequest{RequestID: "management-connection-definition", SQL: `INSERT INTO auth_collection_definitions(id,name,auth_method,enabled,revision,generation,fields_json,providers_json) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"management-oauth", "Management OAuth", "oauth2", 1, 1, "definition-generation", `[ {"name":"name","type":"string","required":true,"max_length":128} ]`, `["google"]`}}); err != nil {
		t.Fatal(err)
	}
	if err := h.BindConnectionManagementAuthorizer(func(r *http.Request, scope string) (string, func() (string, []any), error) {
		if scope != "goauthy.connections.write" || r.Header.Get("X-Reject") != "" {
			return "", nil, errors.New("denied")
		}
		return "member", func() (string, []any) { return "1", nil }, nil
	}); err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string) *http.Request {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:18443"
		r.Header.Set("Authorization", "Bearer owner-token")
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		return r
	}

	created := request(http.MethodPost, "/auth/v1/connection-management/connections/management-oauth", `{"definition_revision":1,"name":"Example connection"}`)
	created.SetPathValue("collection_id", "management-oauth")
	w := httptest.NewRecorder()
	h.ConnectionManagementConnections(w, created)
	if w.Code != http.StatusCreated || w.Header().Get("ETag") != `"1"` || strings.Contains(w.Body.String(), "metadata") {
		t.Fatalf("create status=%d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	var response connectionOverviewConnection
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.ID == "" || response.Generation == "" || response.CollectionID != "management-oauth" || response.OwnerSubject != "member" || response.Name != "Example connection" || response.OAuth2 != nil || response.Uses == nil {
		t.Fatalf("response=%+v err=%v", response, err)
	}

	updated := request(http.MethodPut, "/auth/v1/connection-management/connections/management-oauth/"+response.ID, `{"definition_revision":1,"name":"Renamed Google"}`)
	updated.SetPathValue("collection_id", "management-oauth")
	updated.SetPathValue("connection_id", response.ID)
	updated.Header.Set("If-Match", `"1"`)
	w = httptest.NewRecorder()
	h.ConnectionManagementConnection(w, updated)
	if w.Code != http.StatusOK || w.Header().Get("ETag") != `"2"` || !strings.Contains(w.Body.String(), "Renamed Google") {
		t.Fatalf("update status=%d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}

	var renamed connectionOverviewConnection
	if err := json.Unmarshal(w.Body.Bytes(), &renamed); err != nil || renamed.Generation != response.Generation {
		t.Fatal("rename must preserve the connection generation")
	}
	stale := request(http.MethodPut, "/auth/v1/connection-management/connections/management-oauth/"+response.ID, `{"definition_revision":1,"name":"Stale"}`)
	stale.SetPathValue("collection_id", "management-oauth")
	stale.SetPathValue("connection_id", response.ID)
	stale.Header.Set("If-Match", `"1"`)
	w = httptest.NewRecorder()
	h.ConnectionManagementConnection(w, stale)
	if w.Code != http.StatusConflict {
		t.Fatalf("stale update status=%d body=%s", w.Code, w.Body.String())
	}

	for name, alter := range map[string]func(*http.Request){
		"cookie":      func(r *http.Request) { r.Header.Set("Cookie", "sid=browser") },
		"origin":      func(r *http.Request) { r.Header.Set("Origin", "https://issuer.example.test") },
		"dpop":        func(r *http.Request) { r.Header.Set("DPoP", "proof") },
		"wrong scope": func(r *http.Request) { r.Header.Set("X-Reject", "scope") },
	} {
		t.Run(name, func(t *testing.T) {
			r := request(http.MethodPost, "/auth/v1/connection-management/connections/management-oauth", `{"definition_revision":1,"name":"Blocked"}`)
			r.SetPathValue("collection_id", "management-oauth")
			alter(r)
			w := httptest.NewRecorder()
			h.ConnectionManagementConnections(w, r)
			want := http.StatusUnauthorized
			if name == "origin" || name == "dpop" {
				want = http.StatusBadRequest
			}
			if w.Code != want {
				t.Fatalf("status=%d want=%d body=%s", w.Code, want, w.Body.String())
			}
		})
	}
	for _, body := range []string{`{}`, `{"definition_revision":1}`, `{"definition_revision":1,"name":"x","owner":"attacker"}`, `{"definition_revision":1,"name":"x","name":"x"}`} {
		r := request(http.MethodPost, "/auth/v1/connection-management/connections/management-oauth", body)
		r.SetPathValue("collection_id", "management-oauth")
		w := httptest.NewRecorder()
		h.ConnectionManagementConnections(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("body=%s status=%d", body, w.Code)
		}
	}
}
