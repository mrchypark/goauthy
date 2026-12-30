package rbac

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/authcollection"
	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/saas"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestConnectionManagementOAuthBridgeHTTPBoundary(t *testing.T) {
	t.Parallel()
	h, store, _, _ := membershipHTTPFixture(t)
	if err := h.BindAuthCollections(authcollection.NewStore(store.db)); err != nil {
		t.Fatal(err)
	}
	providers := providerHTTPStore(t, store)
	if err := h.BindSaaSProviderStore(providers); err != nil {
		t.Fatal(err)
	}
	if err := h.BindSaaSCredentials(oauthCredentialHTTPStore(t, store)); err != nil {
		t.Fatal(err)
	}
	if err := h.BindConnectionManagementReturnURI("https://console.example.test/settings/connections/oauth2/callback"); err != nil {
		t.Fatal(err)
	}
	if err := h.BindConnectionManagementAuthorizer(func(r *http.Request, scope string) (string, func() (string, []any), error) {
		if scope != "goauthy.connections.write" || r.Header.Get("Authorization") != "Bearer owner-token" {
			return "", nil, errors.New("denied")
		}
		return "member", func() (string, []any) { return "1", nil }, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := providers.Create(t.Context(), saas.ProviderInput{
		ID: "provider", Name: "Provider", Kind: "oauth2", Enabled: true,
		ClientID: "client", ClientSecret: "secret",
		CallbackURI:      h.issuer + "/auth/v1/saas/callback/provider",
		AuthorizationURL: "https://provider.example/authorize", TokenURL: "https://provider.example/token",
		IdentityEndpoint: "https://provider.example/identity", SubjectField: "sub", Scopes: []string{"openid"}, AuthStyle: "header",
	}, func() (string, []any) { return "1", nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(t.Context(), store.db, rhiza.ExecuteRequest{RequestID: "management-oauth-http-fixture", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO auth_collection_definitions(id,name,auth_method,enabled,revision,generation,fields_json,providers_json) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"oauth-collection", "OAuth collection", "oauth2", 1, 1, "definition-generation", "[]", `["provider"]`}},
		{SQL: `INSERT INTO auth_collection_connections(id,collection_id,owner_subject,state,revision,definition_revision,metadata_json,generation) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"oauth-connection", "oauth-collection", "member", "draft", 1, 1, `{}`, "connection-generation"}},
	}}); err != nil {
		t.Fatal(err)
	}

	start := func(remote string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/auth/v1/connection-management/connections/oauth-collection/oauth-connection/oauth2/start", strings.NewReader(`{"provider_id":"provider","return_state":"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO_123456789"}`))
		r.RemoteAddr = remote
		r.Header.Set("Authorization", "Bearer owner-token")
		r.Header.Set("Content-Type", "application/json")
		r.SetPathValue("collection_id", "oauth-collection")
		r.SetPathValue("connection_id", "oauth-connection")
		return r
	}

	for name, alter := range map[string]func(*http.Request){
		"cookie": func(r *http.Request) { r.Header.Set("Cookie", "sid=browser") },
		"origin": func(r *http.Request) { r.Header.Set("Origin", h.issuer) },
		"query":  func(r *http.Request) { r.URL.RawQuery = "return_to=attacker" },
	} {
		t.Run("start rejects "+name, func(t *testing.T) {
			r := start("127.0.0.1:18443")
			alter(r)
			w := httptest.NewRecorder()
			h.ConnectionManagementOAuth2Start(w, r)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}

	w := httptest.NewRecorder()
	h.ConnectionManagementOAuth2Start(w, start("127.0.0.1:18443"))
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("start status=%d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	var response struct {
		AuthorizationURL string `json:"authorization_url"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || !strings.HasPrefix(response.AuthorizationURL, h.issuer+"/auth/v1/connection-management/oauth2/authorize/") {
		t.Fatalf("response=%s err=%v", w.Body.String(), err)
	}
	ticket := strings.TrimPrefix(response.AuthorizationURL, h.issuer+"/auth/v1/connection-management/oauth2/authorize/")
	if len(ticket) != 43 {
		t.Fatalf("ticket length=%d", len(ticket))
	}
	invalidRecovery := httptest.NewRequest(http.MethodPost, "/auth/v1/connection-management/connections/oauth-collection/oauth-connection/oauth2/start", strings.NewReader(`{"provider_id":"provider","return_state":"short","reconnect_version":1}`))
	invalidRecovery.RemoteAddr = "127.0.0.1:18443"
	invalidRecovery.Header.Set("Authorization", "Bearer owner-token")
	invalidRecovery.Header.Set("Content-Type", "application/json")
	invalidRecovery.SetPathValue("collection_id", "oauth-collection")
	invalidRecovery.SetPathValue("connection_id", "oauth-connection")
	w = httptest.NewRecorder()
	h.ConnectionManagementOAuth2Start(w, invalidRecovery)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid recovery preflight status=%d body=%s", w.Code, w.Body.String())
	}

	issued, err := h.browser.CreateSession(t.Context(), "member", "pwd", time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC), "")
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := browser.SessionCookie(h.issuer, issued.Token, issued.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	authorize := httptest.NewRequest(http.MethodGet, "/auth/v1/connection-management/oauth2/authorize/"+ticket, nil)
	authorize.RemoteAddr = "192.0.2.10:443"
	authorize.SetPathValue("ticket", ticket)
	authorize.AddCookie(cookie)
	w = httptest.NewRecorder()
	h.ConnectionManagementOAuth2Authorize(w, authorize)
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "https://provider.example/authorize?") {
		t.Fatalf("authorize status=%d location=%q body=%s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
}
