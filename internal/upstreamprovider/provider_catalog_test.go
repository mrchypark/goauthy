package upstreamprovider

import (
	"encoding/json"
	"strings"
	"testing"
)

func catalogPreset(t *testing.T, id string) ProviderPreset {
	t.Helper()
	for _, p := range providerCatalog {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("missing preset %s", id)
	return ProviderPreset{}
}

func presetConfig(p ProviderPreset) Config {
	if p.Instance {
		p.Issuer = "https://mail.example.test"
		p.AuthorizationEndpoint = p.Issuer + "/oauth/authorize"
		p.TokenEndpoint = p.Issuer + "/oauth/token"
		p.UserinfoEndpoint = p.Issuer + "/oauth/profile"
	}
	kind, _ := mapProviderKind(p.Typ)
	return Config{Kind: kind, Issuer: p.Issuer, AuthorizationEndpoint: p.AuthorizationEndpoint,
		TokenEndpoint: p.TokenEndpoint, UserInfoEndpoint: p.UserinfoEndpoint,
		JWKSURI: derefString(p.JWKS), ClientID: "test-client", Scopes: strings.Fields(p.Scope),
		ProviderSource: "registry", RuntimeVersion: "profile-v1/" + p.ID + "/v1", Protocol: ProviderProtocol{
			UsePKCE: &p.UsePKCE, ClientSecretBasic: &p.ClientSecretBasic, ClientSecretPost: &p.ClientSecretPost,
		}}
}

func TestProviderCatalogContracts(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range providerCatalog {
		if p.ID == "" || p.Name == "" || seen[p.ID] {
			t.Fatalf("invalid catalog identity %q", p.ID)
		}
		seen[p.ID] = true
		if !p.Supported {
			if p.Note == "" {
				t.Fatalf("unavailable preset %s lacks reason", p.ID)
			}
			continue
		}
		if p.Discovery {
			if p.Typ != AuthProviderTypeOIDC || p.Note == "" {
				t.Fatalf("invalid discovery preset %s", p.ID)
			}
			continue
		}
		cfg := presetConfig(p)
		if err := cfg.Validate(); err != nil {
			t.Errorf("%s runtime config: %v", p.ID, err)
		}
		req := ProviderRequest{Name: p.Name, Typ: p.Typ, Issuer: cfg.Issuer,
			AuthorizationEndpoint: cfg.AuthorizationEndpoint, TokenEndpoint: cfg.TokenEndpoint,
			UserinfoEndpoint: cfg.UserInfoEndpoint, ClientID: "test-client", Scope: p.Scope, JWKS: p.JWKS}
		if err := req.Validate(); err != nil {
			t.Errorf("%s registry request: %v", p.ID, err)
		}
		if p.Typ == AuthProviderTypeOAuthUserInfo {
			if p.SubjectPath == "" || oauthPreset(cfg) == nil {
				t.Fatalf("missing OAuth contract %s", p.ID)
			}
			cfg.TokenEndpoint += "?changed=1"
			if oauthPreset(cfg) != nil {
				t.Fatal("changed authority retained named profile mapping")
			}
		}
	}
}

func TestCatalogOAuthProfileResponses(t *testing.T) {
	// Independent response shapes from the pinned PocketBase adapters and Naver docs.
	for _, tc := range []struct{ id, body, subject, email string }{
		{"kakao", `{"id":9007199254740993,"kakao_account":{"email":"k@example.test","is_email_verified":true}}`, "9007199254740993", "k@example.test"},
		{"naver", `{"resultcode":"00","response":{"id":"naver-account","email":"n@example.test"},"id":"decoy"}`, "naver-account", "n@example.test"},
		{"discord", `{"id":"discord-id","email":"d@example.test","verified":true}`, "discord-id", "d@example.test"},
		{"facebook", `{"id":"fb-id","email":"f@example.test"}`, "fb-id", "f@example.test"},
		{"gitlab", `{"id":42,"email":"g@example.test"}`, "42", "g@example.test"},
		{"gitea", `{"id":43,"email":"untrusted@example.test"}`, "43", ""},
		{"gitee", `{"id":44}`, "44", ""},
		{"bitbucket", `{"uuid":"{bb-uuid}"}`, "{bb-uuid}", ""},
		{"box", `{"id":"box-id","login":"b@example.test"}`, "box-id", "b@example.test"},
		{"instagram", `{"id":"wrong-app-id","user_id":"ig-user"}`, "ig-user", ""},
		{"lark", `{"code":0,"data":{"union_id":"lark-user"}}`, "lark-user", ""},
		{"livechat", `{"id":"live-user","email":"l@example.test"}`, "live-user", "l@example.test"},
		{"notion", `{"id":"bot-id","bot":{"owner":{"user":{"id":"notion-user","person":{"email":"no@example.test"}}}}}`, "notion-user", "no@example.test"},
		{"planningcenter", `{"data":{"id":"pc-user","attributes":{"name":"Example"}}}`, "pc-user", ""},
		{"spotify", `{"id":"spotify-user","email":"not-asserted@example.test"}`, "spotify-user", ""},
		{"strava", `{"id":9007199254740992}`, "9007199254740992", ""},
		{"twitter", `{"data":{"id":"x-user","confirmed_email":"x@example.test"}}`, "x-user", "x@example.test"},
		{"wakatime", `{"data":{"id":"waka-user","email":"w@example.test"}}`, "waka-user", "w@example.test"},
		{"yandex", `{"id":"ya-user","default_email":"ya@example.test"}`, "ya-user", "ya@example.test"},
		{"twitch", `{"data":[{"id":"twitch-user","email":"t@example.test"}]}`, "twitch-user", "t@example.test"},
		{"patreon", `{"data":{"id":"patreon-user","attributes":{"email":"p@example.test"}}}`, "patreon-user", "p@example.test"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			p := catalogPreset(t, tc.id)
			sub, profile, err := parseOAuthUserInfo([]byte(tc.body), &p)
			if err != nil || sub != tc.subject {
				t.Fatalf("subject=%q err=%v", sub, err)
			}
			if (profile == nil) != (tc.email == "") || profile != nil && profile.Email != tc.email {
				t.Fatalf("unexpected email profile: %+v", profile)
			}
		})
	}
}

func TestCatalogOAuthProfileRejections(t *testing.T) {
	for _, tc := range []struct{ id, body string }{
		{"naver", `{"resultcode":"00","id":"wrong","response":{}}`},
		{"naver", `{"resultcode":"024","response":{"id":"wrong"}}`},
		{"naver", `{"resultcode":"00","response":{"id":"a","id":"b"}}`},
		{"kakao", `{"id":1.25}`}, {"kakao", `{"id":1e3}`}, {"kakao", `{"id":-1}`},
		{"discord", `{"id":"x"} {"id":"y"}`},
		{"discord", `{"Id":"wrong"}`}, {"discord", `{"id":12}`},
		{"discord", `{"id":"x","error":"revoked"}`},
		{"discord", `{"id":"x","ignored":{"a":1,"a":2}}`},
		{"twitch", `{"data":[{"id":"a"},{"id":"b"}]}`},
		{"notion", `{"id":"bot","bot":{"owner":{"type":"workspace"}}}`},
	} {
		p := catalogPreset(t, tc.id)
		if sub, _, err := parseOAuthUserInfo([]byte(tc.body), &p); err == nil {
			t.Errorf("%s accepted %s as %q", tc.id, tc.body, sub)
		}
	}
	if _, _, err := parseOAuthUserInfo([]byte(`{"id":"42"}`), nil); err == nil {
		t.Fatal("generic userinfo guessed an id mapping")
	}
	var data any
	if err := strictProviderJSON([]byte(`{"x":{"a":1,"a":2}}`), &data); err == nil {
		t.Fatal("duplicate nested key accepted")
	}
	if !json.Valid(providerCatalogJSON) {
		t.Fatal("invalid catalog JSON")
	}
}
