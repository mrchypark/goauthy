package oauth

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/dcr"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"github.com/ory/fosite"
)

func TestDCRTablePolicy(t *testing.T) {
	const resource = "https://gw.example/mcp"
	allowed := []string{resource}
	for _, raw := range []string{`{}`, `null`, `{"https://gw.example/mcp":"_admin"}`, `{"https://other.example":"members"}`, `{"https://gw.example/mcp":"aa","https://gw.example/mcp":"bb"}`, `{"https://gw.example/mcp":"aa"}{}`} {
		if _, err := ParseDCRTablePolicy("", raw, allowed); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	if _, err := ParseDCRTablePolicy("_admin", "", nil); err == nil {
		t.Fatal("explicit admin binding")
	}
	if (DCRTablePolicy{}).resolve(nil) != AdminUserTableID {
		t.Fatal("legacy default")
	}
	for _, fallback := range []string{"", "users"} {
		p, err := ParseDCRTablePolicy(fallback, `{"https://gw.example/mcp":"members"}`, allowed)
		if err != nil || p.resolve(nil) != fallback || p.resolve([]string{resource}) != "members" || p.resolve([]string{resource + "/"}) != fallback || p.resolve([]string{resource, resource}) != "" {
			t.Fatal("invalid resource routing", err)
		}
	}
}

func TestDCRTableAuthorizationSession(t *testing.T) {
	ctx := t.Context()
	db := oauthTestDB(t)
	server := oauthTestServer(t, db, randomSecret(t))
	const resource = "https://gw.example/mcp"
	policy, err := ParseDCRTablePolicy("users", `{"https://gw.example/mcp":"members"}`, []string{resource})
	if err != nil {
		t.Fatal(err)
	}
	server.oidc = &OIDCConfig{DCRTables: policy}
	server.store.dynamicClients = dcr.NewStore(db, dcr.Config{BrowserResources: server.oidc.dcrBrowserResources()})
	reg, err := server.store.dynamicClients.Create(ctx, dcr.CreateRequest{ClientID: "dcr-test", RedirectURIs: []string{"https://client.example/callback"}, GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"}, Scopes: []string{"goauthy.read"}, TokenEndpointAuthMethod: dcr.TokenEndpointAuthClientBasic, Name: "DCR test"})
	if err != nil {
		t.Fatal(err)
	}
	server.allowedResources = map[string]struct{}{resource: {}}
	q := url.Values{"response_type": {"code"}, "client_id": {reg.ClientID}, "redirect_uri": {"https://client.example/callback"}, "scope": {"goauthy.read"}, "state": {strings.Repeat("s", 32)}, "code_challenge": {strings.Repeat("A", 43)}, "code_challenge_method": {"S256"}}
	for _, route := range []struct{ resource, table string }{{"", "users"}, {resource, "members"}} {
		if route.resource != "" {
			q.Set("resource", route.resource)
		}
		view, err := server.ValidateAuthorizationRequest(httptest.NewRequest("GET", "/oidc/authorize?"+q.Encode(), nil))
		if err != nil || view.UserTableID != route.table || !view.UntrustedClient {
			t.Fatalf("resource=%q table=%q err=%v", route.resource, view.UserTableID, err)
		}
	}
	request := fosite.NewAuthorizeRequest()
	request.Client, err = server.store.dynamicClients.GetClient(ctx, reg.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	if server.authorizationTable(request) != "users" || server.store.isTrustedClient(request.Client) {
		t.Fatal("default binding or trust")
	}
	token := fosite.NewAccessRequest(nil)
	token.Client = request.Client
	token.SetRequestedAudience(fosite.Arguments{resource})
	for _, grant := range []string{"authorization_code", "refresh_token"} {
		token.GrantTypes = fosite.Arguments{grant}
		if err := server.applyTokenResourceIndicator(token, url.Values{"resource": {resource}}); err != nil {
			t.Fatal(err)
		}
		if err := server.applyTokenResourceIndicator(token, url.Values{"resource": {resource + "/other"}}); err == nil {
			t.Fatal("resource change accepted")
		}
	}
	now := time.Now().UTC()
	source := oidcTestSessionID(23)
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "seed-user-table-current-binding", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO login_collection_definitions(id,name,identifier,registration_enabled,auth_methods_json,provider_ids_json,fields_json,revision,enabled,created_at_unix_ms,updated_at_unix_ms,oidc_enabled) VALUES('members','Members','email',0,'["password"]','[]','[]',1,1,0,0,1)`},
		{SQL: `INSERT INTO login_collection_users(collection_id,id,identifier,password_phc,fields_json,created_at_unix_ms,updated_at_unix_ms) VALUES('members','member-1','member@example.test','phc','{}',0,0)`},
		{SQL: `INSERT INTO login_collection_sessions(token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method) VALUES(?,'members','member-1',?,?, 'password')`, Args: []any{source, now.UnixMilli(), now.Add(time.Hour).UnixMilli()}},
	}}); err != nil {
		t.Fatal(err)
	}
	auth := &userTableAuthorization{tableID: "members", userID: "member-1", loginSID: source}
	sub := UserTableSubject(auth.tableID, auth.userID)
	if _, err = server.createUserTableOIDCSession(ctx, request, sub, auth); err == nil {
		t.Fatal("cross table login")
	}
	request.SetRequestedAudience(fosite.Arguments{resource})
	sid, err := server.createUserTableOIDCSession(ctx, request, sub, auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "remove-dcr-test", SQL: "DELETE FROM dynamic_oauth_clients WHERE client_id=?", Args: []any{reg.ClientID}}); err != nil {
		t.Fatal(err)
	}
	if _, err = server.userTableSessionAssurance(ctx, sub, sid, reg.ClientID); err == nil {
		t.Fatal("deleted client retained session")
	}
	if _, err = server.createUserTableOIDCSession(ctx, request, sub, auth); err == nil {
		t.Fatal("stale DCR client created session")
	}
}

func TestDCRAllowedResources(t *testing.T) {
	const resource = "https://api.example/mcp"
	allowed := []string{resource, "https://other.example"}
	for _, raw := range []string{"null", "{}", "bad", `[null]`, `["http://api.example/mcp"]`, `["https://api.example/mcp/"]`, `["https://api.example/mcp","https://api.example/mcp"]`} {
		if _, err := ParseDCRAllowedResources(raw, allowed); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	tables, err := ParseDCRTablePolicy("", `{"https://other.example":"members"}`, allowed)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"", "https://other.example"}, {`[]`, ""}, {`["https://api.example/mcp"]`, resource},
	} {
		resources, err := ParseDCRAllowedResources(tc.raw, allowed)
		if err != nil {
			t.Fatal(err)
		}
		config := OIDCConfig{DCRTables: tables, DCRAllowedResources: resources}
		if strings.Join(config.dcrBrowserResources(), ",") != tc.want {
			t.Errorf("wrong audience defaults for %q", tc.raw)
		}
		for _, r := range allowed {
			if config.dcrResourceAllowed(r) != (r == tc.want) {
				t.Errorf("wrong token resource policy for %q", tc.raw)
			}
		}
		if tables.resolve([]string{resource}) != "" || tables.resolve([]string{allowed[1]}) != "members" {
			t.Fatal("resource allowlist changed table selection")
		}
	}
}

func TestDCRGlobalBrowserResourceBinding(t *testing.T) {
	const root = "https://api.example"
	const resource = root + "/mcp"
	const other = "https://other.example"
	ctx := t.Context()
	db := oauthTestDB(t)
	server := oauthTestServer(t, db, randomSecret(t))
	resources, err := ParseDCRAllowedResources(`["https://api.example","https://api.example/mcp"]`, []string{root, resource, other})
	if err != nil {
		t.Fatal(err)
	}
	server.oidc = &OIDCConfig{DCRAllowedResources: resources}
	server.allowedResources = map[string]struct{}{root: {}, other: {}}
	store := dcr.NewStore(db, dcr.Config{BrowserResources: server.oidc.dcrBrowserResources()})
	server.store.dynamicClients = store
	reg, err := store.Create(ctx, dcr.CreateRequest{ClientID: "mcp-client", RedirectURIs: []string{"https://client.example/cb"}, GrantTypes: []string{"authorization_code", "refresh_token"}, ResponseTypes: []string{"code"}, Scopes: []string{"goauthy.read", "offline_access"}, TokenEndpointAuthMethod: dcr.TokenEndpointAuthNone, Name: "MCP"})
	if err != nil {
		t.Fatal(err)
	}
	q := url.Values{"response_type": {"code"}, "client_id": {reg.ClientID}, "redirect_uri": {"https://client.example/cb"}, "scope": {"goauthy.read"}, "state": {strings.Repeat("s", 32)}, "code_challenge": {strings.Repeat("A", 43)}, "code_challenge_method": {"S256"}}
	validate := func(r string) (AuthorizationRequest, error) {
		q.Set("resource", r)
		return server.ValidateAuthorizationRequest(httptest.NewRequest("GET", "/oidc/authorize?"+q.Encode(), nil))
	}
	for _, target := range []string{root, resource} {
		if view, err := validate(target); err != nil || view.UserTableID != AdminUserTableID || !view.UntrustedClient {
			t.Fatalf("global DCR authorization for %s: %v", target, err)
		}
	}
	if _, err := validate(other); err == nil {
		t.Fatal("accepted globally known but DCR-disallowed resource")
	}
	token := fosite.NewAccessRequest(nil)
	token.Client, err = store.GetClient(ctx, reg.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.validateDeviceResource(ctx, token.Client, resource); err == nil {
		t.Fatal("device acquired dynamic-only target")
	}
	token.GrantTypes = fosite.Arguments{"client_credentials"}
	if err := server.applyTokenResourceIndicator(token, url.Values{"resource": {resource}}); err == nil {
		t.Fatal("machine acquired dynamic-only target")
	}
	for _, grant := range []string{"authorization_code", "refresh_token"} {
		token.GrantTypes = fosite.Arguments{grant}
		token.SetRequestedAudience(fosite.Arguments{resource})
		if err := server.applyTokenResourceIndicator(token, url.Values{"resource": {resource}}); err != nil {
			t.Fatal(err)
		}
		for _, values := range [][]string{{root}, {other}, {resource, resource}} {
			if server.applyTokenResourceIndicator(token, url.Values{"resource": values}) == nil {
				t.Fatal("invalid resource accepted")
			}
		}
		if err := server.applyTokenResourceIndicator(token, nil); err != nil {
			t.Fatal(err)
		}
		server.oidc.DCRAllowedResources = []string{root}
		if server.applyTokenResourceIndicator(token, nil) == nil {
			t.Fatal("removed resource accepted when omitted at token endpoint")
		}
		server.oidc.DCRAllowedResources = resources
		token.SetRequestedAudience(nil)
		if server.applyTokenResourceIndicator(token, url.Values{"resource": {resource}}) == nil {
			t.Fatal("added resource at token exchange")
		}
	}
}

func TestDynamicClientResourceCatalog(t *testing.T) {
	const root = "https://gw.example"
	const mcp = root + "/mcp"
	bootstrap := []string{root}
	for _, raw := range []string{"", "[]"} {
		catalog, err := ParseDynamicClientResources(raw, bootstrap)
		if err != nil || len(catalog) != 1 || catalog[0] != root {
			t.Fatalf("legacy catalog: %v", err)
		}
	}
	for _, raw := range []string{"null", "{}", `["http://gw.example"]`, `["https://gw.example"]`, `["https://gw.example/mcp","https://gw.example/mcp"]`, `["https://gw.example/mcp#x"]`, `["https://gw.example/mcp?q=1"]`} {
		if _, err := ParseDynamicClientResources(raw, bootstrap); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	const extra = `["https://gw.example/mcp"]`
	catalog, err := ParseDynamicClientResources(extra, bootstrap)
	if err != nil || len(catalog) != 2 || catalog[1] != mcp {
		t.Fatal("missing resource", err)
	}
	if _, err := ParseDCRAllowedResources(extra, bootstrap); err == nil {
		t.Fatal("DCR resource admitted without extension")
	}
	if _, err := ParseCIMDPolicy(extra, "", bootstrap); err == nil {
		t.Fatal("CIMD resource admitted without extension")
	}
	catalog[0] = "changed"
	if bootstrap[0] != root {
		t.Fatal("catalog aliases bootstrap resources")
	}
}
