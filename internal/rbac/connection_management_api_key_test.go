package rbac

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/authcollection"
	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/saas"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestConnectionManagementAPIKeyLifecycleAndOverviewStatus(t *testing.T) {
	t.Parallel()
	h, store, _, _ := membershipHTTPFixture(t)
	if err := h.BindAuthCollections(authcollection.NewStore(store.db)); err != nil {
		t.Fatal(err)
	}
	creds := oauthCredentialHTTPStore(t, store)
	if err := h.BindSaaSCredentials(creds); err != nil {
		t.Fatal(err)
	}
	insertActive(t, store.db, "other-owner")

	// Seed an unbound api_key collection, a disabled api_key collection, and an oauth2 collection.
	if _, err := storage.Execute(t.Context(), store.db, rhiza.ExecuteRequest{RequestID: "mgmt-apikey-fixture", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO auth_collection_definitions(id,name,auth_method,enabled,revision,generation,fields_json,providers_json) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"apikey-col", "API Key", "api_key", 1, 1, "def-gen-1", "[]", `[]`}},
		{SQL: `INSERT INTO auth_collection_definitions(id,name,auth_method,enabled,revision,generation,fields_json,providers_json) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"disabled-col", "Disabled Key", "api_key", 0, 1, "def-gen-2", "[]", `[]`}},
		{SQL: `INSERT INTO auth_collection_definitions(id,name,auth_method,enabled,revision,generation,fields_json,providers_json) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"oauth-col", "OAuth", "oauth2", 1, 1, "def-gen-3", "[]", `["google"]`}},
		{SQL: `INSERT INTO auth_collection_connections(id,collection_id,owner_subject,state,revision,definition_revision,metadata_json,generation) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"conn-1", "apikey-col", "member", "draft", 1, 1, `{"name":"Gowid"}`, "gen-1"}},
		{SQL: `INSERT INTO auth_collection_connections(id,collection_id,owner_subject,state,revision,definition_revision,metadata_json,generation) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"conn-disabled", "disabled-col", "member", "draft", 1, 1, `{"name":"Disabled"}`, "gen-2"}},
		{SQL: `INSERT INTO auth_collection_connections(id,collection_id,owner_subject,state,revision,definition_revision,metadata_json,generation) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"conn-oauth", "oauth-col", "member", "draft", 1, 1, `{"name":"Google"}`, "gen-3"}},
		{SQL: `INSERT INTO auth_collection_connections(id,collection_id,owner_subject,state,revision,definition_revision,metadata_json,generation) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"other-conn", "apikey-col", "other-owner", "draft", 1, 1, `{"name":"Other"}`, "gen-other"}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := h.BindConnectionManagementAuthorizer(func(r *http.Request, scope string) (string, func() (string, []any), error) {
		if scope != "goauthy.connections.read" && scope != "goauthy.connections.write" {
			return "", nil, errors.New("unexpected scope")
		}
		if r.Header.Get("Authorization") != "Bearer human-token" {
			return "", nil, errors.New("missing bearer")
		}
		return "member", func() (string, []any) { return "1", nil }, nil
	}); err != nil {
		t.Fatal(err)
	}

	overview := func() map[string]*connectionOverviewAPIKey {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/auth/v1/connection-management/overview", nil)
		r.RemoteAddr = "127.0.0.1:18443"
		r.Header.Set("Authorization", "Bearer human-token")
		w := httptest.NewRecorder()
		h.ConnectionManagementOverview(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("overview status=%d body=%s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "super-secret-api-key") {
			t.Fatalf("overview leaked secret API key: %s", w.Body.String())
		}
		var out connectionManagementOverview
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode overview: %v", err)
		}
		result := map[string]*connectionOverviewAPIKey{}
		for _, col := range out.Collections {
			for _, conn := range col.Connections {
				result[conn.ID] = conn.APIKey
			}
		}
		return result
	}

	// 1. Initial overview: api_key connection has {registered:false, version:0}; oauth2 and disabled omit api_key.
	initial := overview()
	if initial["conn-1"] == nil || initial["conn-1"].Registered || initial["conn-1"].Version != 0 {
		t.Fatalf("initial conn-1 api_key=%+v, want {false, 0}", initial["conn-1"])
	}
	if initial["conn-oauth"] != nil {
		t.Fatalf("oauth connection must omit api_key, got %+v", initial["conn-oauth"])
	}
	if _, ok := initial["conn-disabled"]; !ok {
		t.Fatalf("disabled api_key collection should not break overview")
	}

	apiKeyReq := func(method, collectionID, connectionID, body string) *http.Request {
		r := httptest.NewRequest(method, "/auth/v1/connection-management/connections/"+collectionID+"/"+connectionID+"/api-key", strings.NewReader(body))
		r.SetPathValue("collection_id", collectionID)
		r.SetPathValue("connection_id", connectionID)
		r.RemoteAddr = "127.0.0.1:18443"
		r.Header.Set("Authorization", "Bearer human-token")
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		return r
	}

	// 2. PUT registers v1 and never echoes the secret.
	w := httptest.NewRecorder()
	h.ConnectionManagementAPIKey(w, apiKeyReq(http.MethodPut, "apikey-col", "conn-1", `{"api_key":"super-secret-api-key-1","version":0}`))
	if w.Code != http.StatusOK || w.Header().Get("ETag") != `"1"` || strings.Contains(w.Body.String(), "super-secret-api-key") {
		t.Fatalf("put v1 status=%d etag=%q body=%s", w.Code, w.Header().Get("ETag"), w.Body.String())
	}
	var status accountConnectionAPIKeyResponse
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil || !status.Registered || status.Version != 1 {
		t.Fatalf("put v1 response=%+v err=%v", status, err)
	}

	// Overview reflects registered v1.
	afterV1 := overview()
	if afterV1["conn-1"] == nil || !afterV1["conn-1"].Registered || afterV1["conn-1"].Version != 1 {
		t.Fatalf("afterV1 conn-1=%+v", afterV1["conn-1"])
	}

	// 3. Stale PUT version=0 conflicts (409).
	w = httptest.NewRecorder()
	h.ConnectionManagementAPIKey(w, apiKeyReq(http.MethodPut, "apikey-col", "conn-1", `{"api_key":"super-secret-api-key-stale","version":0}`))
	if w.Code != http.StatusConflict {
		t.Fatalf("stale put status=%d body=%s", w.Code, w.Body.String())
	}

	// 4. PUT rotates v1 -> v2.
	w = httptest.NewRecorder()
	h.ConnectionManagementAPIKey(w, apiKeyReq(http.MethodPut, "apikey-col", "conn-1", `{"api_key":"super-secret-api-key-2","version":1}`))
	if w.Code != http.StatusOK || w.Header().Get("ETag") != `"2"` || strings.Contains(w.Body.String(), "super-secret-api-key") {
		t.Fatalf("rotate v2 status=%d etag=%q body=%s", w.Code, w.Header().Get("ETag"), w.Body.String())
	}

	// 5. Security boundary checks: GET rejected (405 with security headers), Cookie/Origin/CSRF/DPoP/If-Match/query on PUT rejected, cross-owner rejected (404).
	w = httptest.NewRecorder()
	h.ConnectionManagementAPIKey(w, apiKeyReq(http.MethodGet, "apikey-col", "conn-1", ""))
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Cache-Control") == "" {
		t.Fatalf("GET must be 405 with security headers, got %d headers=%v", w.Code, w.Header())
	}
	for _, hdr := range [][2]string{{"Cookie", "sid=abc"}, {"Origin", "https://evil.example"}, {"X-CSRF-Token", "tok"}, {"DPoP", "proof"}, {"If-Match", `"2"`}} {
		r := apiKeyReq(http.MethodPut, "apikey-col", "conn-1", `{"api_key":"super-secret-api-key-3","version":2}`)
		r.Header.Set(hdr[0], hdr[1])
		w = httptest.NewRecorder()
		h.ConnectionManagementAPIKey(w, r)
		if w.Code != http.StatusBadRequest && w.Code != http.StatusUnauthorized {
			t.Fatalf("header %s=%s status=%d", hdr[0], hdr[1], w.Code)
		}
	}
	queryReq := apiKeyReq(http.MethodPut, "apikey-col", "conn-1", `{"api_key":"super-secret-api-key-3","version":2}`)
	queryReq.URL.RawQuery = "x=1"
	w = httptest.NewRecorder()
	h.ConnectionManagementAPIKey(w, queryReq)
	if w.Code != http.StatusUnauthorized && w.Code != http.StatusBadRequest {
		t.Fatalf("query param put status=%d, want 400/401", w.Code)
	}
	w = httptest.NewRecorder()
	h.ConnectionManagementAPIKey(w, apiKeyReq(http.MethodPut, "apikey-col", "other-conn", `{"api_key":"super-secret-api-key-other","version":0}`))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-owner put status=%d, want 404", w.Code)
	}

	// 6. DELETE requires empty body (400), valid If-Match (428), rejects cross-owner (404) & stale If-Match (409), succeeds with If-Match: "2" -> {registered:false, version:2}.
	badDelBody := apiKeyReq(http.MethodDelete, "apikey-col", "conn-1", `{"version":2}`)
	badDelBody.Header.Set("If-Match", `"2"`)
	w = httptest.NewRecorder()
	h.ConnectionManagementAPIKey(w, badDelBody)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("delete with body status=%d, want 400", w.Code)
	}
	w = httptest.NewRecorder()
	h.ConnectionManagementAPIKey(w, apiKeyReq(http.MethodDelete, "apikey-col", "conn-1", ""))
	if w.Code != http.StatusPreconditionRequired {
		t.Fatalf("delete without If-Match status=%d, want 428", w.Code)
	}
	zeroIfMatch := apiKeyReq(http.MethodDelete, "apikey-col", "conn-1", "")
	zeroIfMatch.Header.Set("If-Match", `"0"`)
	w = httptest.NewRecorder()
	h.ConnectionManagementAPIKey(w, zeroIfMatch)
	if w.Code != http.StatusPreconditionRequired {
		t.Fatalf("delete zero If-Match status=%d, want 428", w.Code)
	}
	otherDel := apiKeyReq(http.MethodDelete, "apikey-col", "other-conn", "")
	otherDel.Header.Set("If-Match", `"1"`)
	w = httptest.NewRecorder()
	h.ConnectionManagementAPIKey(w, otherDel)
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-owner delete status=%d, want 404", w.Code)
	}
	r := apiKeyReq(http.MethodDelete, "apikey-col", "conn-1", "")
	r.Header.Set("If-Match", `"1"`)
	w = httptest.NewRecorder()
	h.ConnectionManagementAPIKey(w, r)
	if w.Code != http.StatusConflict {
		t.Fatalf("delete stale If-Match status=%d, want 409", w.Code)
	}
	r = apiKeyReq(http.MethodDelete, "apikey-col", "conn-1", "")
	r.Header.Set("If-Match", `"2"`)
	w = httptest.NewRecorder()
	h.ConnectionManagementAPIKey(w, r)
	if w.Code != http.StatusOK || w.Header().Get("ETag") != `"2"` {
		t.Fatalf("delete v2 status=%d etag=%q body=%s", w.Code, w.Header().Get("ETag"), w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil || status.Registered || status.Version != 2 {
		t.Fatalf("delete response=%+v err=%v", status, err)
	}
	afterRevoke := overview()
	if afterRevoke["conn-1"] == nil || afterRevoke["conn-1"].Registered || afterRevoke["conn-1"].Version != 2 {
		t.Fatalf("afterRevoke conn-1=%+v, want {false, 2}", afterRevoke["conn-1"])
	}
}

func TestConnectionManagementBoundAPIKeyRequiresExactConnectorDigest(t *testing.T) {
	t.Parallel()
	h, store, _, _ := membershipHTTPFixture(t)
	if err := h.BindAuthCollections(authcollection.NewStore(store.db)); err != nil {
		t.Fatal(err)
	}
	creds := oauthCredentialHTTPStore(t, store)
	if err := h.BindSaaSCredentials(creds); err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 51)
	}
	if err := os.WriteFile(filepath.Join(d, "master"), []byte(base64.RawURLEncoding.EncodeToString(key)), 0600); err != nil {
		t.Fatal(err)
	}
	kr, err := oidc.LoadKeyring(d, "master")
	if err != nil {
		t.Fatal(err)
	}
	providers, err := saas.NewProviderStore(store.db, kr)
	if err != nil {
		t.Fatal(err)
	}
	connectorCfg := saas.APIKeyConnectorConfig{
		ID:     "gowid",
		Header: "Authorization",
		Prefix: "",
		Operations: []saas.APIKeyOperationConfig{{
			ID:             "expenses",
			URL:            "https://openapi.gowid.com/v2/expense-statements",
			ResponseFields: map[string]string{"status": "string"},
		}},
	}
	connector, err := saas.NewAPIKeyConnector(connectorCfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := providers.Create(t.Context(), saas.ProviderInput{
		ID:        "gowid",
		Name:      "Gowid",
		Kind:      "api_key",
		Enabled:   true,
		Connector: &connectorCfg,
	}, func() (string, []any) { return "1", nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(t.Context(), store.db, rhiza.ExecuteRequest{RequestID: "mgmt-bound-apikey-fixture", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO auth_collection_definitions(id,name,auth_method,enabled,revision,generation,fields_json,providers_json) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"gowid-col", "Gowid", "api_key", 1, 1, "def-gen", "[]", `["gowid"]`}},
		{SQL: `INSERT INTO auth_collection_connections(id,collection_id,owner_subject,state,revision,definition_revision,metadata_json,generation) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"gowid-conn", "gowid-col", "member", "draft", 1, 1, `{"name":"Corp Card"}`, "gen-gowid"}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := h.BindConnectionManagementAuthorizer(func(r *http.Request, scope string) (string, func() (string, []any), error) {
		return "member", func() (string, []any) { return "1", nil }, nil
	}); err != nil {
		t.Fatal(err)
	}

	put := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPut, "/auth/v1/connection-management/connections/gowid-col/gowid-conn/api-key", strings.NewReader(body))
		r.SetPathValue("collection_id", "gowid-col")
		r.SetPathValue("connection_id", "gowid-conn")
		r.RemoteAddr = "127.0.0.1:18443"
		r.Header.Set("Authorization", "Bearer human-token")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ConnectionManagementAPIKey(w, r)
		return w
	}

	// Missing connector_digest on a provider-bound collection fails with 409 Conflict.
	if w := put(`{"api_key":"gowid-secret-key","version":0}`); w.Code != http.StatusConflict {
		t.Fatalf("missing digest status=%d body=%s", w.Code, w.Body.String())
	}
	// Wrong digest fails with 400 Bad Request.
	if w := put(`{"api_key":"gowid-secret-key","version":0,"connector_digest":"wrong"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("wrong digest status=%d body=%s", w.Code, w.Body.String())
	}
	// Exact connector digest succeeds with 200 OK {registered:true, version:1}.
	w := put(`{"api_key":"gowid-secret-key","version":0,"connector_digest":"` + connector.Digest() + `"}`)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "gowid-secret-key") {
		t.Fatalf("bound put status=%d body=%s", w.Code, w.Body.String())
	}
}
