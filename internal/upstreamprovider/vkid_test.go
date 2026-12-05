package upstreamprovider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestVKIDAuthorizationAndContract(t *testing.T) {
	cfg := presetConfig(catalogPreset(t, "vkid"))
	store := newTestStore()
	result, err := GenerateAuthorizationURL(t.Context(), DefaultCryptoProvider(), cfg, store,
		AuthorizationParams{CallbackURI: "https://local.example/callback", Scopes: cfg.Scopes,
			ProviderSource: cfg.ProviderSource, RuntimeVersion: cfg.RuntimeVersion},
		DigestSHA256("browser"), testPID, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(result.URL)
	if err != nil || u.Scheme+"://"+u.Host+u.Path != "https://id.vk.ru/authorize" {
		t.Fatalf("authorize URL: %v %v", u, err)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "s256" || q.Get("code_challenge") != DigestSHA256(result.Transaction.PKCEVerifier) ||
		q.Get("state") == "" || q.Get("client_id") != cfg.ClientID || q.Get("redirect_uri") != result.Transaction.CallbackURI ||
		q.Get("response_type") != "code" || q.Get("scope") != "email" || q.Has("nonce") || q.Has("client_secret") {
		t.Fatal("incorrect VK ID authorization parameters")
	}
	if _, err := NewOAuth2TokenExchanger(map[string]Config{testPID: cfg}, nil, nil); err != nil {
		t.Fatal("VK ID incorrectly required a secret", err)
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { v := false; c.Protocol.UsePKCE = &v },
		func(c *Config) { v := true; c.Protocol.ClientSecretBasic = &v },
		func(c *Config) { v := true; c.Protocol.ClientSecretPost = &v },
		func(c *Config) { c.TokenEndpoint = "https://other.example/token" },
	} {
		changed := cloneConfig(cfg)
		mutate(&changed)
		if changed.Validate() == nil {
			t.Fatal("invalid VK ID authority or protocol accepted")
		}
	}
	legacy := cfg
	legacy.RuntimeVersion = "old-generic-version"
	if isVKID(legacy) || isVKID(presetConfig(catalogPreset(t, "vk"))) {
		t.Fatal("VK ID mapping changed legacy identity contracts")
	}
}

func TestVKIDExchange(t *testing.T) {
	const validToken = `{"access_token":"vkid-access","token_type":"Bearer","state":"bound-state","user_id":9007199254740993,"id_token":"ignored-unverified"}`
	const validUser = `{"user":{"user_id":"9007199254740993","email":"vkid@example.test"}}`
	for _, tc := range []struct {
		name, token, user string
		status            int
		ok                bool
	}{
		{"success", validToken, validUser, 200, true},
		{"no_email", validToken, `{"user":{"user_id":"9007199254740993"}}`, 200, true},
		{"string_token_id", strings.Replace(validToken, `:9007199254740993`, `:"9007199254740993"`, 1), validUser, 200, true},
		{"wrong_state", strings.Replace(validToken, "bound-state", "wrong-state", 1), validUser, 200, false},
		{"missing_state", `{"access_token":"vkid-access","token_type":"Bearer","user_id":9007199254740993}`, validUser, 200, false},
		{"duplicate_state", strings.TrimSuffix(validToken, "}") + `,"state":"bound-state"}`, validUser, 200, false},
		{"missing_id", `{"access_token":"vkid-access","token_type":"Bearer","state":"bound-state"}`, validUser, 200, false},
		{"bad_type", strings.Replace(validToken, "Bearer", "MAC", 1), validUser, 200, false},
		{"error_and_token", strings.TrimSuffix(validToken, "}") + `,"error":"denied"}`, validUser, 200, false},
		{"redirect", validToken, validUser, 302, false},
		{"token_error", `{"error":"invalid_grant"}`, validUser, 400, false},
		{"adjacent_numeric_user", validToken, `{"user":{"user_id":"9007199254740992"}}`, 200, false},
		{"empty_profile_error", validToken, `{"error":"","user":{"user_id":"9007199254740993"}}`, 200, false},
		{"mismatched_user", validToken, `{"user":{"user_id":"123"}}`, 200, false},
		{"profile_error", validToken, `{"error":"denied","user":{"user_id":"9007199254740993"}}`, 200, false},
		{"ambiguous_user", validToken, `{"user":{"user_id":"123","user_id":"9007199254740993"}}`, 200, false},
		{"noncanonical_user", validToken, `{"user":{"user_id":"09007199254740993"}}`, 200, false},
		{"missing_user", validToken, `{"user":{"email":"vkid@example.test"}}`, 200, false},
		{"oversize_profile", validToken, strings.Repeat(" ", userinfoMaxBytes+1), 200, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := presetConfig(catalogPreset(t, "vkid"))
			calls, userCalls := 0, 0
			client := &http.Client{Transport: catalogTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.Header.Get("Authorization") != "" || r.ParseForm() != nil {
					t.Fatal("incorrect VK ID HTTP method, encoding, or authentication")
				}
				body, status := tc.token, tc.status
				switch r.URL.Scheme + "://" + r.URL.Host + r.URL.Path {
				case cfg.TokenEndpoint:
					q := r.PostForm
					if len(r.PostForm) != 7 || r.PostForm.Get("code") != "authorization-code" || len(r.URL.Query()) != 0 ||
						q.Get("grant_type") != "authorization_code" || q.Get("client_id") != cfg.ClientID ||
						q.Get("redirect_uri") != "https://local.example/callback" || q.Get("code_verifier") != "stored-verifier" ||
						q.Get("device_id") != "device+id/opaque=" || q.Get("state") != "bound-state" || r.Form.Has("client_secret") {
						t.Fatal("incorrect VK ID token request parameters")
					}
				case cfg.UserInfoEndpoint:
					userCalls++
					if len(r.URL.Query()) != 1 || r.URL.Query().Get("client_id") != cfg.ClientID || len(r.PostForm) != 1 || r.PostForm.Get("access_token") != "vkid-access" {
						t.Fatal("incorrect VK ID user-info request")
					}
					body, status = tc.user, 200
				default:
					t.Fatalf("unexpected outbound URL %s", r.URL.Redacted())
				}
				return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}, "Location": {"https://other.example/redirect"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			e, err := NewOAuth2TokenExchanger(map[string]Config{testPID: cfg}, map[string]string{testPID: "must-not-be-sent"}, client)
			if err != nil {
				t.Fatal(err)
			}
			ctx, err := callbackExchangeContext(t.Context(), "bound-state", url.Values{"state": {"bound-state"}, "code": {"authorization-code"}, "device_id": {"device+id/opaque="}}.Encode(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			result, err := e.ExchangeCode(ctx, testPID, "https://local.example/callback", "authorization-code", "stored-verifier")
			if (err == nil) != tc.ok || calls == 0 || calls > 2 {
				t.Fatalf("result=%+v err=%v calls=%d", result, err, calls)
			}
			if tc.ok && (userCalls != 1 || result.Subject.Subject != "9007199254740993" || result.IDToken != "") {
				t.Fatalf("incorrect VK ID identity: %+v", result)
			}
			if tc.ok {
				if tc.name == "no_email" {
					if result.OAuthProfile != nil {
						t.Fatal("invented email for VK ID account")
					}
				} else if result.OAuthProfile == nil || result.OAuthProfile.Email != "vkid@example.test" {
					t.Fatal("missing unverified profile email")
				}
			}
			if strings.Contains(tc.name, "state") && userCalls != 0 {
				t.Fatal("unbound token reached user-info API")
			}
		})
	}
}

func TestVKIDExchangeRequiresCallbackInputs(t *testing.T) {
	cfg := presetConfig(catalogPreset(t, "vkid"))
	e, err := NewOAuth2TokenExchanger(map[string]Config{testPID: cfg}, nil, &http.Client{Transport: catalogTransport(func(*http.Request) (*http.Response, error) {
		t.Fatal("invalid callback inputs reached external API")
		return nil, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []context.Context{t.Context(), authorizationCodeContext(t.Context(), "state"), context.WithValue(t.Context(), vkidDeviceIDKey{}, "device")} {
		if _, err := e.ExchangeCode(ctx, testPID, "https://local.example/callback", "code", "verifier"); err == nil {
			t.Fatal("missing state/device ID accepted")
		}
	}
}

func TestVKIDPKCEBindsTransactions(t *testing.T) {
	cfg := presetConfig(catalogPreset(t, "vkid"))
	store := newTestStore()
	var flows []*AuthorizationResult
	var states []string
	for range 2 {
		flow, err := GenerateAuthorizationURL(t.Context(), DefaultCryptoProvider(), cfg, store,
			AuthorizationParams{CallbackURI: "https://local.example/callback", Scopes: cfg.Scopes,
				ProviderSource: cfg.ProviderSource, RuntimeVersion: cfg.RuntimeVersion},
			DigestSHA256("browser"), testPID, fixedNow)
		if err != nil {
			t.Fatal(err)
		}
		flows = append(flows, flow)
		u, _ := url.Parse(flow.URL)
		states = append(states, u.Query().Get("state"))
	}
	if flows[0].Transaction.PKCEVerifier == flows[1].Transaction.PKCEVerifier || states[0] == states[1] {
		t.Fatal("authorization flows reused PKCE or state")
	}
	profileCalls := 0
	client := &http.Client{Transport: catalogTransport(func(r *http.Request) (*http.Response, error) {
		if r.ParseForm() != nil {
			t.Fatal("malformed outgoing form")
		}
		body, status := `{"user":{"user_id":"42"}}`, 200
		if r.URL.String() == cfg.TokenEndpoint {
			index := 0
			if r.PostForm.Get("code") == "code-b" {
				index = 1
			}
			authorizeURL, _ := url.Parse(flows[index].URL)
			if DigestSHA256(r.PostForm.Get("code_verifier")) != authorizeURL.Query().Get("code_challenge") {
				status, body = 400, `{"error":"invalid_grant"}`
			} else {
				encoded, _ := json.Marshal(map[string]any{"access_token": "access", "token_type": "Bearer", "state": r.PostForm.Get("state"), "user_id": 42})
				body = string(encoded)
			}
		} else if r.URL.Scheme+"://"+r.URL.Host+r.URL.Path == cfg.UserInfoEndpoint {
			profileCalls++
		} else {
			t.Fatal("unexpected exchange destination")
		}
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	e, err := NewOAuth2TokenExchanger(map[string]Config{testPID: cfg}, nil, client)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := callbackExchangeContext(t.Context(), states[0], url.Values{"state": {states[0]}, "code": {"code-b"}, "device_id": {"device"}}.Encode(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExchangeCode(ctx, testPID, flows[0].Transaction.CallbackURI, "code-b", flows[0].Transaction.PKCEVerifier); err == nil || profileCalls != 0 {
		t.Fatal("swapped authorization code bypassed PKCE")
	}
	if result, err := e.ExchangeCode(ctx, testPID, flows[0].Transaction.CallbackURI, "code-a", flows[0].Transaction.PKCEVerifier); err != nil || result.Subject.Subject != "42" || profileCalls != 1 {
		t.Fatalf("valid PKCE failed: %+v %v", result, err)
	}
}

func TestVKIDProfileRedirectRefused(t *testing.T) {
	cfg := presetConfig(catalogPreset(t, "vkid"))
	calls := 0
	client := &http.Client{Transport: catalogTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() == cfg.TokenEndpoint {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"access_token":"access","token_type":"Bearer","state":"state","user_id":42}`))}, nil
		}
		if r.URL.Scheme+"://"+r.URL.Host+r.URL.Path != cfg.UserInfoEndpoint {
			t.Fatal("profile redirect leaked access-token body")
		}
		return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"https://other.example/redirect"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
	e, err := NewOAuth2TokenExchanger(map[string]Config{testPID: cfg}, nil, client)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := callbackExchangeContext(t.Context(), "state", "state=state&code=code&device_id=device", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExchangeCode(ctx, testPID, "https://local.example/callback", "code", "verifier"); err == nil || calls != 2 {
		t.Fatal("VK ID followed profile redirect")
	}
}
