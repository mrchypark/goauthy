package saas

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

type backlotRewriteTransport struct {
	target *url.URL
	base   http.RoundTripper
	header http.Header
}

func (rt *backlotRewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL = &url.URL{
		Scheme:   rt.target.Scheme,
		Host:     rt.target.Host,
		Path:     strings.TrimRight(rt.target.Path, "/") + req.URL.Path,
		RawQuery: req.URL.RawQuery,
	}
	clone.Host = rt.target.Host
	for k, vals := range rt.header {
		clone.Header.Del(k)
		for _, v := range vals {
			clone.Header.Add(k, v)
		}
	}
	base := rt.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(clone)
}

type backlotUsersMeta struct {
	Org        string `json:"org"`
	AdminToken string `json:"admin_token"`
	Users      []struct {
		Email  string   `json:"email"`
		Name   string   `json:"name"`
		Token  string   `json:"token"`
		Groups []string `json:"groups"`
	} `json:"users"`
}

func requireBacklot(t *testing.T) (*url.URL, backlotUsersMeta) {
	t.Helper()
	raw := strings.TrimSpace(os.Getenv("GOAUTHY_BACKLOT_URL"))
	if raw == "" {
		t.Skip("GOAUTHY_BACKLOT_URL is not set; run scripts/e2e-backlot.sh to execute Backlot integration tests")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		t.Fatalf("invalid GOAUTHY_BACKLOT_URL=%q: %v", raw, err)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(strings.TrimRight(raw, "/") + "/_meta/users")
	if err != nil {
		t.Fatalf("fetch backlot /_meta/users: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("backlot /_meta/users returned HTTP %d", resp.StatusCode)
	}
	var meta backlotUsersMeta
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		t.Fatalf("decode backlot /_meta/users: %v", err)
	}
	if meta.AdminToken == "" || len(meta.Users) < 2 {
		t.Fatalf("unexpected backlot users corpus: admin=%v users=%d", meta.AdminToken != "", len(meta.Users))
	}
	return u, meta
}

func newBacklotClient(target *url.URL, extra http.Header) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &backlotRewriteTransport{
			target: target,
			header: extra,
		},
	}
}

func TestBacklotAPIKeyConnectors(t *testing.T) {
	target, meta := requireBacklot(t)
	ava := meta.Users[0]

	cases := []struct {
		name      string
		cfg       APIKeyConnectorConfig
		token     string
		operation string
		extraHdr  http.Header
		check     func(t *testing.T, res map[string]json.RawMessage)
	}{
		{
			name: "slack_auth_test_admin",
			cfg: APIKeyConnectorConfig{
				ID:     "slack",
				Header: "Authorization",
				Prefix: "Bearer ",
				Operations: []APIKeyOperationConfig{{
					ID:  "auth_test",
					URL: "https://backlot.invalid/slack/api/auth.test",
					ResponseFields: map[string]string{
						"ok":      "boolean",
						"team":    "string",
						"user":    "string",
						"team_id": "string",
						"user_id": "string",
					},
				}},
			},
			token:     meta.AdminToken,
			operation: "auth_test",
			check: func(t *testing.T, res map[string]json.RawMessage) {
				if string(res["ok"]) != "true" {
					t.Fatalf("expected ok=true, got %s", res["ok"])
				}
				if len(res["team"]) == 0 || len(res["user_id"]) == 0 {
					t.Fatalf("missing slack identity fields: %v", res)
				}
			},
		},
		{
			name: "slack_auth_test_invalid_token",
			cfg: APIKeyConnectorConfig{
				ID:     "slack-invalid",
				Header: "Authorization",
				Prefix: "Bearer ",
				Operations: []APIKeyOperationConfig{{
					ID:  "auth_test",
					URL: "https://backlot.invalid/slack/api/auth.test",
					ResponseFields: map[string]string{
						"ok":    "boolean",
						"error": "string",
					},
				}},
			},
			token:     "invalid-backlot-token",
			operation: "auth_test",
			check: func(t *testing.T, res map[string]json.RawMessage) {
				if string(res["ok"]) != "false" || string(res["error"]) != `"invalid_auth"` {
					t.Fatalf("expected invalid_auth, got %v", res)
				}
			},
		},
		{
			name: "github_org_bearer",
			cfg: APIKeyConnectorConfig{
				ID:     "github",
				Header: "Authorization",
				Prefix: "Bearer ",
				Operations: []APIKeyOperationConfig{{
					ID:  "org",
					URL: "https://backlot.invalid/github/orgs/" + meta.Org,
					ResponseFields: map[string]string{
						"id":    "integer",
						"login": "string",
						"type":  "string",
					},
				}},
			},
			token:     meta.AdminToken,
			operation: "org",
			check: func(t *testing.T, res map[string]json.RawMessage) {
				if string(res["login"]) != `"`+meta.Org+`"` || string(res["type"]) != `"Organization"` {
					t.Fatalf("unexpected github org payload: %v", res)
				}
			},
		},
		{
			name: "gmail_profile_bearer",
			cfg: APIKeyConnectorConfig{
				ID:     "gmail",
				Header: "Authorization",
				Prefix: "Bearer ",
				Operations: []APIKeyOperationConfig{{
					ID:  "profile",
					URL: "https://backlot.invalid/gmail/v1/users/me/profile",
					ResponseFields: map[string]string{
						"emailAddress":  "string",
						"messagesTotal": "integer",
						"threadsTotal":  "integer",
						"historyId":     "string",
					},
				}},
			},
			token:     ava.Token,
			operation: "profile",
			check: func(t *testing.T, res map[string]json.RawMessage) {
				if !strings.Contains(string(res["emailAddress"]), "@") {
					t.Fatalf("unexpected gmail emailAddress: %s", res["emailAddress"])
				}
			},
		},
		{
			name: "msteams_me_bearer",
			cfg: APIKeyConnectorConfig{
				ID:     "msteams",
				Header: "Authorization",
				Prefix: "Bearer ",
				Operations: []APIKeyOperationConfig{{
					ID:  "me",
					URL: "https://backlot.invalid/msgraph/v1.0/me",
					ResponseFields: map[string]string{
						"id":          "string",
						"displayName": "string",
					},
				}},
			},
			token:     ava.Token,
			operation: "me",
			check: func(t *testing.T, res map[string]json.RawMessage) {
				if len(res["id"]) < 3 || len(res["displayName"]) < 3 {
					t.Fatalf("unexpected msgraph /me payload: %v", res)
				}
			},
		},
		{
			name: "confluence_spaces_bearer",
			cfg: APIKeyConnectorConfig{
				ID:     "confluence",
				Header: "Authorization",
				Prefix: "Bearer ",
				Operations: []APIKeyOperationConfig{{
					ID:  "spaces",
					URL: "https://backlot.invalid/atlassian/wiki/rest/api/space",
					ResponseFields: map[string]string{
						"size":  "integer",
						"limit": "integer",
					},
				}},
			},
			token:     meta.AdminToken,
			operation: "spaces",
			check: func(t *testing.T, res map[string]json.RawMessage) {
				if string(res["limit"]) != "25" {
					t.Fatalf("unexpected confluence limit: %v", res)
				}
			},
		},
		{
			name: "notion_users_me_bearer",
			cfg: APIKeyConnectorConfig{
				ID:     "notion",
				Header: "Authorization",
				Prefix: "Bearer ",
				Operations: []APIKeyOperationConfig{{
					ID:  "me",
					URL: "https://backlot.invalid/notion/v1/users/me",
					ResponseFields: map[string]string{
						"object": "string",
						"id":     "string",
						"name":   "string",
						"type":   "string",
					},
				}},
			},
			token:     ava.Token,
			operation: "me",
			extraHdr:  http.Header{"Notion-Version": []string{"2022-06-28"}},
			check: func(t *testing.T, res map[string]json.RawMessage) {
				if string(res["object"]) != `"user"` || string(res["type"]) != `"person"` {
					t.Fatalf("unexpected notion /users/me payload: %v", res)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, store, db, b := credentialStoreFixture(t)
			if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{
				RequestID: "backlot-method-" + tc.name,
				SQL:       `UPDATE auth_collection_definitions SET auth_method='api_key',providers_json='[]' WHERE id=?`,
				Args:      []any{b.CollectionID},
			}); err != nil {
				t.Fatal(err)
			}
			connector, err := NewAPIKeyConnector(tc.cfg)
			if err != nil {
				t.Fatalf("NewAPIKeyConnector: %v", err)
			}
			connector.client = newBacklotClient(target, tc.extraHdr)
			authority := func() (string, []any) { return "1", nil }
			if _, err := store.PutBoundAPIKey(ctx, b.Owner, b.CollectionID, b.ConnectionID, 0, tc.token, connector, connector.Digest(), authority); err != nil {
				t.Fatalf("PutBoundAPIKey: %v", err)
			}
			res, err := store.CallAPIKey(ctx, b.Owner, b.CollectionID, b.ConnectionID, connector, tc.operation, authority)
			if err != nil {
				t.Fatalf("CallAPIKey(%s): %v", tc.operation, err)
			}
			tc.check(t, res)

			// Revocation must block subsequent calls immediately.
			if err := store.RevokeAPIKey(ctx, b.Owner, b.CollectionID, b.ConnectionID, 1, authority); err != nil {
				t.Fatalf("RevokeAPIKey: %v", err)
			}
			if _, err := store.CallAPIKey(ctx, b.Owner, b.CollectionID, b.ConnectionID, connector, tc.operation, authority); err == nil {
				t.Fatal("expected CallAPIKey failure after RevokeAPIKey")
			}
		})
	}
}

func TestBacklotGitHubParseUserID(t *testing.T) {
	target, meta := requireBacklot(t)
	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(target.String(), "/")+"/github/orgs/"+meta.Org, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+meta.AdminToken)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("github org returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	id, ok := parseUserID(body)
	if !ok || id == "" {
		t.Fatalf("parseUserID failed on Backlot GitHub payload: ok=%v body=%s", ok, body)
	}
}

func TestBacklotVendorAuthAndACLIsolation(t *testing.T) {
	target, meta := requireBacklot(t)
	base := strings.TrimRight(target.String(), "/")
	client := &http.Client{Timeout: 5 * time.Second}
	ava := meta.Users[0]
	bob := meta.Users[1]

	// 1. Google Drive ACL isolation: admin sees at least as many files as non-admin users,
	//    and non-admin users see a strictly filtered subset of the corpus.
	driveCount := func(token string) int {
		req, err := http.NewRequest(http.MethodGet, base+"/drive/v3/files", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("drive files request failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("drive files returned HTTP %d", resp.StatusCode)
		}
		var payload struct {
			Files []json.RawMessage `json:"files"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		return len(payload.Files)
	}
	adminFiles := driveCount(meta.AdminToken)
	avaFiles := driveCount(ava.Token)
	bobFiles := driveCount(bob.Token)
	if adminFiles == 0 || avaFiles >= adminFiles || bobFiles >= adminFiles {
		t.Fatalf("expected Drive ACL filtering: admin=%d ava=%d bob=%d", adminFiles, avaFiles, bobFiles)
	}

	// 2. Linear requires a bare token (Bearer prefix must return HTTP 400).
	linearPost := func(authHeader string) int {
		req, err := http.NewRequest(http.MethodPost, base+"/linear/graphql", bytes.NewReader([]byte(`{"query":"{ viewer { id } }"}`)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", authHeader)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("linear request failed: %v", err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if code := linearPost(ava.Token); code != http.StatusOK {
		t.Fatalf("linear bare token expected 200, got %d", code)
	}
	if code := linearPost("Bearer " + ava.Token); code != http.StatusBadRequest {
		t.Fatalf("linear Bearer token expected 400, got %d", code)
	}

	// 3. HubSpot contacts endpoint responds with results list.
	req, err := http.NewRequest(http.MethodGet, base+"/hubspot/crm/v3/objects/contacts?limit=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+meta.AdminToken)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("hubspot contacts request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("hubspot contacts returned HTTP %d", resp.StatusCode)
	}
	var hs struct {
		Results []json.RawMessage `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&hs); err != nil || len(hs.Results) == 0 {
		t.Fatalf("hubspot contacts decode/empty: len=%d err=%v", len(hs.Results), err)
	}
}
