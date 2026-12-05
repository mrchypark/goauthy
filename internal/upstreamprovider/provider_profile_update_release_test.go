package upstreamprovider

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestCatalogProfileUpdateRetainsRuntimeContract(t *testing.T) {
	for _, tc := range []struct {
		id      string
		body    string
		subject string
	}{
		{id: "naver", body: `{"resultcode":"00","response":{"id":"naver-user"}}`, subject: "naver-user"},
		{id: "kakao", body: `{"id":9007199254740993}`, subject: "9007199254740993"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			f := newMutationFixture(t)
			preset := catalogPreset(t, tc.id)
			secret := "before-update-secret"
			req := ProviderRequest{
				Name:                  preset.Name,
				Typ:                   preset.Typ,
				Enabled:               true,
				Issuer:                preset.Issuer,
				AuthorizationEndpoint: preset.AuthorizationEndpoint,
				TokenEndpoint:         preset.TokenEndpoint,
				UserinfoEndpoint:      preset.UserinfoEndpoint,
				ClientID:              "release-test-client",
				ClientSecret:          &secret,
				Scope:                 preset.Scope,
				UsePKCE:               preset.UsePKCE,
				ClientSecretBasic:     preset.ClientSecretBasic,
				ClientSecretPost:      preset.ClientSecretPost,
			}
			const providerID = "AbCdEfGhIjKlMnOpQrStUvWx"
			if _, err := f.store.CreateAuthorized(f.ctx, providerID, f.newRequestID("create"), req, f.keys, f.principal); err != nil {
				t.Fatal(err)
			}

			updatedSecret := "after-update-secret"
			req.Name += " Updated"
			req.ClientSecret = &updatedSecret
			if _, err := f.store.UpdateAuthorized(f.ctx, providerID, f.newRequestID("update"), req, f.keys, f.principal); err != nil {
				t.Fatal(err)
			}

			cfg, storedSecret, err := f.store.RuntimeConfig(f.ctx, providerID)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(cfg.RuntimeVersion, "profile-v1/"+tc.id+"/") || catalogProfile(cfg) == nil {
				t.Fatalf("runtime version lost %s profile contract: %q", tc.id, cfg.RuntimeVersion)
			}
			if storedSecret == nil || *storedSecret != updatedSecret {
				t.Fatalf("stored secret = %q, want rotated secret", derefString(storedSecret))
			}

			calls := 0
			client := &http.Client{Transport: catalogTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.String() != cfg.UserInfoEndpoint || r.Header.Get("Authorization") != "Bearer access-token" {
					t.Fatalf("unexpected userinfo request: %s authorization=%q", r.URL, r.Header.Get("Authorization"))
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}
			exchanger, err := NewOAuth2TokenExchanger(map[string]Config{providerID: cfg}, map[string]string{providerID: *storedSecret}, client)
			if err != nil {
				t.Fatal(err)
			}
			result, err := exchanger.exchangeOAuthUserInfo(f.ctx, providerID, cfg, "access-token")
			if err != nil || result.Subject == nil || result.Subject.Subject != tc.subject || calls != 1 {
				t.Fatalf("userinfo exchange result=%+v calls=%d err=%v", result, calls, err)
			}
		})
	}
}

func TestLegacyUntaggedProfileUpdateKeepsGenericContract(t *testing.T) {
	f := newMutationFixture(t)
	preset := catalogPreset(t, "kakao")
	secret := "before-update-secret"
	req := ProviderRequest{
		Name: preset.Name, Typ: preset.Typ, Enabled: true, Issuer: preset.Issuer,
		AuthorizationEndpoint: preset.AuthorizationEndpoint, TokenEndpoint: preset.TokenEndpoint,
		UserinfoEndpoint: preset.UserinfoEndpoint, ClientID: "release-test-client", ClientSecret: &secret,
		Scope: preset.Scope, UsePKCE: preset.UsePKCE, ClientSecretBasic: preset.ClientSecretBasic, ClientSecretPost: preset.ClientSecretPost,
	}
	const providerID = "ZyXwVuTsRqPoNmLkJiHgFeDc"
	if _, err := f.store.CreateAuthorized(f.ctx, providerID, f.newRequestID("create"), req, f.keys, f.principal); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(f.ctx, f.db, rhiza.ExecuteRequest{RequestID: f.newRequestID("legacy-version"), SQL: "UPDATE auth_provider_runtime_versions SET version='legacy-generic-version' WHERE provider_id=?", Args: []any{providerID}}); err != nil {
		t.Fatal(err)
	}

	updatedSecret := "after-update-secret"
	req.Name += " Updated"
	req.ClientSecret = &updatedSecret
	if _, err := f.store.UpdateAuthorized(f.ctx, providerID, f.newRequestID("update"), req, f.keys, f.principal); err != nil {
		t.Fatal(err)
	}
	cfg, storedSecret, err := f.store.RuntimeConfig(f.ctx, providerID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(cfg.RuntimeVersion, "profile-v1/") || catalogProfile(cfg) != nil {
		t.Fatalf("legacy generic connection acquired catalog contract: %q", cfg.RuntimeVersion)
	}

	client := &http.Client{Transport: catalogTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != cfg.UserInfoEndpoint || r.Header.Get("Authorization") != "Bearer access-token" {
			t.Fatalf("unexpected userinfo request: %s authorization=%q", r.URL, r.Header.Get("Authorization"))
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"sub":"legacy-subject","id":123}`))}, nil
	})}
	exchanger, err := NewOAuth2TokenExchanger(map[string]Config{providerID: cfg}, map[string]string{providerID: *storedSecret}, client)
	if err != nil {
		t.Fatal(err)
	}
	result, err := exchanger.exchangeOAuthUserInfo(f.ctx, providerID, cfg, "access-token")
	if err != nil || result.Subject == nil || result.Subject.Subject != "legacy-subject" {
		t.Fatalf("generic userinfo exchange result=%+v err=%v", result, err)
	}
}
