package rbac

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/authcollection"
	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/saas"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestConnectionManagementOverviewIsBearerMetadataOnly(t *testing.T) {
	t.Parallel()
	h, store, _, _ := membershipHTTPFixture(t)
	if err := h.BindAuthCollections(authcollection.NewStore(store.db)); err != nil {
		t.Fatal(err)
	}
	if err := h.BindSaaSCredentials(oauthCredentialHTTPStore(t, store)); err != nil {
		t.Fatal(err)
	}
	insertActive(t, store.db, "other-owner")
	if _, err := storage.Execute(t.Context(), store.db, rhiza.ExecuteRequest{RequestID: "overview-fixture", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO auth_collection_definitions(id,name,auth_method,enabled,revision,generation,fields_json,providers_json) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"overview-key", "Overview key", "api_key", 1, 1, "definition-generation", "[]", `[]`}},
		{SQL: `INSERT INTO auth_collection_definitions(id,name,auth_method,enabled,revision,generation,fields_json,providers_json) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"overview-oauth", "Overview OAuth", "oauth2", 1, 1, "oauth-definition-generation", "[]", `["google"]`}},
		{SQL: `INSERT INTO auth_collection_connections(id,collection_id,owner_subject,state,revision,definition_revision,metadata_json,generation) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"member-overview", "overview-key", "member", "draft", 3, 1, `{"name":"Member connection","api_key":"not-exported","nested":{"secret":"not-exported"}}`, "member-generation"}},
		{SQL: `INSERT INTO auth_collection_connections(id,collection_id,owner_subject,state,revision,definition_revision,metadata_json,generation) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"member-oauth-draft", "overview-oauth", "member", "draft", 1, 1, `{}`, "oauth-generation"}},
		{SQL: `INSERT INTO auth_collection_connections(id,collection_id,owner_subject,state,revision,definition_revision,metadata_json,generation) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"other-overview", "overview-key", "other-owner", "draft", 1, 1, `{"name":"Other connection"}`, "other-generation"}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := h.BindConnectionManagementAuthorizer(func(r *http.Request, scope string) (string, func() (string, []any), error) {
		if scope != "goauthy.connections.read" {
			return "", nil, errors.New("wrong scope")
		}
		switch r.Header.Get("X-Test-Reject") {
		case "scope", "client", "audience":
			return "", nil, errors.New("rejected")
		}
		return "member", func() (string, []any) { return "1", nil }, nil
	}); err != nil {
		t.Fatal(err)
	}
	definitions, err := h.authCollections.ListDefinitions(t.Context(), func() (string, []any) { return "1", nil })
	if err != nil {
		t.Fatalf("direct definitions: %v", err)
	}
	for _, definition := range definitions {
		connections, err := h.authCollections.ListConnections(t.Context(), "member", definition.ID, func() (string, []any) { return "1", nil })
		if err != nil {
			t.Fatalf("direct connections: %T", err)
		}
		for _, connection := range connections {
			if _, err := h.connectionOverviewProjection(t.Context(), "member", definition, connection, func() (string, []any) { return "1", nil }); err != nil {
				t.Fatalf("direct projection: %T", err)
			}
		}
	}

	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/auth/v1/connection-management/overview", nil)
		r.RemoteAddr = "127.0.0.1:18443"
		r.Header.Set("Authorization", "Bearer human-token")
		return r
	}
	w := httptest.NewRecorder()
	h.ConnectionManagementOverview(w, request())
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status=%d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	if strings.Contains(w.Body.String(), "not-exported") || strings.Contains(w.Body.String(), `"metadata"`) || strings.Contains(w.Body.String(), "other-overview") {
		t.Fatalf("credential or other owner leaked: %s", w.Body.String())
	}
	var body struct {
		Collections []struct {
			ID          string   `json:"id"`
			Providers   []string `json:"providers"`
			Connections []struct {
				ID           string `json:"id"`
				Name         string `json:"name"`
				OAuth2       any    `json:"oauth2"`
				OwnerSubject string `json:"owner_subject"`
				Uses         []any  `json:"uses"`
			} `json:"connections"`
		} `json:"collections"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || len(body.Collections) != 2 {
		t.Fatalf("body=%s err=%v", w.Body.String(), err)
	}
	items := map[string]struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		OAuth2       any    `json:"oauth2"`
		OwnerSubject string `json:"owner_subject"`
		Uses         []any  `json:"uses"`
	}{}
	for _, collection := range body.Collections {
		if collection.ID == "overview-oauth" && (len(collection.Providers) != 1 || collection.Providers[0] != "google") {
			t.Fatalf("provider IDs=%v", collection.Providers)
		}
		for _, connection := range collection.Connections {
			items[connection.ID] = connection
		}
	}
	item, ok := items["member-overview"]
	if !ok {
		t.Fatalf("member connection missing: %+v", items)
	}
	if item.ID != "member-overview" || item.Name != "Member connection" || item.OwnerSubject != "member" || item.OAuth2 != nil || len(item.Uses) != 0 {
		t.Fatalf("unexpected overview item=%+v", item)
	}
	if draft, ok := items["member-oauth-draft"]; !ok || draft.OAuth2 != nil || draft.Name != "member-oauth-draft" {
		t.Fatalf("OAuth draft must have null oauth2 and ID fallback name: %+v", draft)
	}

	// The handler only reads. Verify the original row and revision are intact.
	current, err := h.authCollections.GetConnection(t.Context(), "member", "overview-key", "member-overview", func() (string, []any) { return "1", nil })
	if err != nil || current.Revision != 3 || string(current.Metadata) != `{"name":"Member connection","api_key":"not-exported","nested":{"secret":"not-exported"}}` {
		t.Fatalf("overview mutated connection=%+v err=%v", current, err)
	}

	for _, reject := range []string{"scope", "client", "audience"} {
		t.Run("reject "+reject, func(t *testing.T) {
			r := request()
			r.Header.Set("X-Test-Reject", reject)
			w := httptest.NewRecorder()
			h.ConnectionManagementOverview(w, r)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
	for name, alter := range map[string]func(*http.Request){
		"cookie": func(r *http.Request) { r.Header.Set("Cookie", "session=browser") },
		"origin": func(r *http.Request) { r.Header.Set("Origin", "https://issuer.example.test") },
		"query":  func(r *http.Request) { r.URL.RawQuery = "x=1" },
		"body":   func(r *http.Request) { r.Body = httptest.NewRequest(http.MethodPost, "/", strings.NewReader("x")).Body },
		"dpop":   func(r *http.Request) { r.Header.Set("DPoP", "proof") },
	} {
		t.Run("reject "+name, func(t *testing.T) {
			r := request()
			alter(r)
			w := httptest.NewRecorder()
			h.ConnectionManagementOverview(w, r)
			want := http.StatusBadRequest
			if name == "cookie" || name == "query" {
				want = http.StatusUnauthorized
			}
			if w.Code != want {
				t.Fatalf("status=%d want=%d body=%s", w.Code, want, w.Body.String())
			}
		})
	}
	for _, remote := range []string{"192.0.2.10:8443", "bad-address"} {
		t.Run("bearer across pods "+remote, func(t *testing.T) {
			r := request()
			r.RemoteAddr = remote
			r.Header.Set("X-Forwarded-For", "127.0.0.1")
			w := httptest.NewRecorder()
			h.ConnectionManagementOverview(w, r)
			if w.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}

func TestConnectionManagementOverviewProviderDisplayLabelUsesStoredProviderName(t *testing.T) {
	h, store, _, _ := membershipHTTPFixture(t)
	providers := providerHTTPStore(t, store)
	if err := h.BindSaaSProviderStore(providers); err != nil {
		t.Fatal(err)
	}
	if _, err := providers.Create(t.Context(), saas.ProviderInput{
		ID: "google-drive", Name: "Google Drive", Kind: "oauth2", Enabled: true,
		ClientID: "client", ClientSecret: "secret", CallbackURI: "https://app.example/callback",
		AuthorizationURL: "https://accounts.google.com/o/oauth2/v2/auth", TokenURL: "https://oauth2.googleapis.com/token",
		IdentityEndpoint: "https://openidconnect.googleapis.com/v1/userinfo", SubjectField: "sub", Scopes: []string{"openid"}, AuthStyle: "params",
	}, func() (string, []any) { return "1", nil }); err != nil {
		t.Fatal(err)
	}
	label, err := h.connectionOverviewProviderDisplayLabel(t.Context(), "google-drive", func() (string, []any) { return "1", nil })
	if err != nil || label != "Google Drive" {
		t.Fatalf("label=%q err=%v", label, err)
	}
	// Revoked credentials retain the provider ID after the provider is deleted.
	if err := providers.Delete(t.Context(), "google-drive", 1, func() (string, []any) { return "1", nil }); err != nil {
		t.Fatal(err)
	}
	label, err = h.connectionOverviewProviderDisplayLabel(t.Context(), "google-drive", func() (string, []any) { return "1", nil })
	if err != nil || label != "" {
		t.Fatalf("deleted provider label=%q err=%v", label, err)
	}
	h.saasProviderStore = nil
	label, err = h.connectionOverviewProviderDisplayLabel(t.Context(), "google-drive", func() (string, []any) { return "1", nil })
	if err != nil || label != "" {
		t.Fatalf("unbound label=%q err=%v", label, err)
	}
}

func TestConnectionManagementOverviewConsumerDisplayLabelUsesStoredClientName(t *testing.T) {
	h, store, _, _ := membershipHTTPFixture(t)
	h.clients = clients.NewStore(store.db, nil)
	if _, err := storage.Execute(t.Context(), store.db, rhiza.ExecuteRequest{RequestID: "overview-consumer-name", SQL: `INSERT INTO managed_oauth_clients(id,generation,revision,enabled,deleted,metadata_json) VALUES(?,?,?,?,?,?)`, Args: []any{"example-worker", "consumer-generation", 1, 1, 0, `{"name":"Scheduled sync","confidential":true,"redirect_uris":[],"scopes":[],"default_scopes":[],"enabled_flows":[],"audience":[]}`}}); err != nil {
		t.Fatal(err)
	}
	label, err := h.connectionOverviewConsumerDisplayLabel(t.Context(), "example-worker", func() (string, []any) { return "1", nil })
	if err != nil || label != "Scheduled sync" {
		t.Fatalf("label=%q err=%v", label, err)
	}
	label, err = h.connectionOverviewConsumerDisplayLabel(t.Context(), "unknown-consumer", func() (string, []any) { return "1", nil })
	if err != nil || label != "" {
		t.Fatalf("unknown label=%q err=%v", label, err)
	}
}

func TestConnectionManagementOverviewConnectionLimitHasNoPartialResponse(t *testing.T) {
	t.Parallel()
	h, store, _, _ := membershipHTTPFixture(t)
	if err := h.BindAuthCollections(authcollection.NewStore(store.db)); err != nil {
		t.Fatal(err)
	}
	if err := h.BindSaaSCredentials(oauthCredentialHTTPStore(t, store)); err != nil {
		t.Fatal(err)
	}
	if err := h.BindConnectionManagementAuthorizer(func(*http.Request, string) (string, func() (string, []any), error) {
		return "member", func() (string, []any) { return "1", nil }, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(t.Context(), store.db, rhiza.ExecuteRequest{RequestID: "overview-limit-definition", SQL: `INSERT INTO auth_collection_definitions(id,name,auth_method,enabled,revision,generation,fields_json,providers_json) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"overview-limit", "Limit", "api_key", 1, 1, "definition-generation", "[]", `[]`}}); err != nil {
		t.Fatal(err)
	}
	statements := make([]rhiza.SQLStatement, 0, connectionOverviewMaxConnections+1)
	for i := 0; i <= connectionOverviewMaxConnections; i++ {
		statements = append(statements, rhiza.SQLStatement{SQL: `INSERT INTO auth_collection_connections(id,collection_id,owner_subject,state,revision,definition_revision,metadata_json,generation) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{fmt.Sprintf("limit-%02d", i), "overview-limit", "member", "draft", 1, 1, `{}`, fmt.Sprintf("generation-%02d", i)}})
	}
	for start := 0; start < len(statements); start += 64 {
		end := start + 64
		if end > len(statements) {
			end = len(statements)
		}
		if _, err := storage.Execute(t.Context(), store.db, rhiza.ExecuteRequest{RequestID: fmt.Sprintf("overview-limit-fixture-%d", start), Statements: statements[start:end]}); err != nil {
			t.Fatal(err)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/auth/v1/connection-management/overview", nil)
	r.RemoteAddr = "[::1]:18443"
	r.Header.Set("Authorization", "Bearer human-token")
	w := httptest.NewRecorder()
	h.ConnectionManagementOverview(w, r)
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "limit-00") {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestConnectionManagementOverviewResponseLimitHasNoPartialResponse(t *testing.T) {
	t.Parallel()
	h, store, _, _ := membershipHTTPFixture(t)
	if err := h.BindAuthCollections(authcollection.NewStore(store.db)); err != nil {
		t.Fatal(err)
	}
	if err := h.BindSaaSCredentials(oauthCredentialHTTPStore(t, store)); err != nil {
		t.Fatal(err)
	}
	if err := h.BindConnectionManagementAuthorizer(func(*http.Request, string) (string, func() (string, []any), error) {
		return "member", func() (string, []any) { return "1", nil }, nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(t.Context(), store.db, rhiza.ExecuteRequest{RequestID: "overview-size-definition", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO auth_collection_definitions(id,name,auth_method,enabled,revision,generation,fields_json,providers_json) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"overview-size", "Size", "api_key", 1, 1, "definition-generation", "[]", `[]`}},
		{SQL: `INSERT INTO auth_collection_connections(id,collection_id,owner_subject,state,revision,definition_revision,metadata_json,generation) VALUES(?,?,?,?,?,?,?,?)`, Args: []any{"overview-size-connection", "overview-size", "member", "draft", 1, 1, `{}`, "connection-generation"}},
	}}); err != nil {
		t.Fatal(err)
	}
	statements := make([]rhiza.SQLStatement, 0, 256)
	purpose := strings.Repeat("p", 4096)
	for i := 0; i < 256; i++ {
		statements = append(statements, rhiza.SQLStatement{SQL: `INSERT INTO saas_use_grants(id,owner_subject,collection_id,connection_id,consumer_client_id,mode,purpose,resource,generation,consumer_generation,provider_id,connector_digest,revision,provider_revision,expires_at_unix_ms,revoked,allow_refresh) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, Args: []any{fmt.Sprintf("size-grant-%03d", i), "member", "overview-size", "overview-size-connection", "consumer", "proxy", purpose, "https://resource.example.test", "connection-generation", "consumer-generation", "api-key", "", 1, 0, int64(1), 0, 0}})
	}
	for start := 0; start < len(statements); start += 16 {
		if _, err := storage.Execute(t.Context(), store.db, rhiza.ExecuteRequest{RequestID: fmt.Sprintf("overview-size-grants-%d", start), Statements: statements[start : start+16]}); err != nil {
			t.Fatal(err)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/auth/v1/connection-management/overview", nil)
	r.RemoteAddr = "127.0.0.1:18443"
	r.Header.Set("Authorization", "Bearer human-token")
	w := httptest.NewRecorder()
	h.ConnectionManagementOverview(w, r)
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "size-grant-") {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}
