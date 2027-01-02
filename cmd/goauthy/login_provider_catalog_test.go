package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/mrchypark/goauthy/internal/admin"
	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/login"
	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/testbrowser"
	sharedUI "github.com/mrchypark/goauthy/internal/ui"
	"github.com/mrchypark/goauthy/internal/upstreamprovider"
)

func TestLoginProviderRegistryActivation(t *testing.T) {
	db, keys := providerRegistryTestDB(t)
	registry, err := upstreamprovider.NewRegistryStore(db, providerRegistryTestKeyring(t))
	if err != nil {
		t.Fatal(err)
	}
	api, err := upstreamprovider.NewRegistryHandler(registry, keys, func(w http.ResponseWriter, r *http.Request, mutation bool) bool {
		if mutation && r.Header.Get("X-CSRF-Token") != "test-csrf" {
			w.WriteHeader(http.StatusForbidden)
			return false
		}
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mountProviderRegistryRoutes(mux, api)
	bs, err := browser.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	is, err := identity.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	os, err := oauth.NewServer(t.Context(), db, bytes.Repeat([]byte{1}, 32), "test-client", "0123456789abcdef", "http://localhost/callback")
	if err != nil {
		t.Fatal(err)
	}
	h, err := login.New("http://localhost/tenant", bs, is, os)
	if err != nil {
		t.Fatal(err)
	}
	h.SetUpstreamProviderCatalog(func(ctx context.Context) ([]login.UpstreamProvider, error) {
		return loginProviderCatalog(ctx, registry, nil, nil, "http://localhost/tenant")
	})
	request := drtValidRequest()
	request.Name, request.Typ = "Google Login", upstreamprovider.AuthProviderTypeGoogle
	request.Enabled = false
	var provider upstreamprovider.ProviderResponse
	mutate := func(t *testing.T, method, path string) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", "test-csrf")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s: status=%d body=%s", method, path, w.Code, w.Body.String())
		}
		return w
	}
	w := mutate(t, http.MethodPost, "/auth/v1/providers/create")
	if err := json.Unmarshal(w.Body.Bytes(), &provider); err != nil || provider.ID == "" {
		t.Fatalf("create response: %v", err)
	}
	for _, enabled := range []bool{false, true, false, true} {
		request.Enabled = enabled
		mutate(t, http.MethodPut, "/auth/v1/providers/"+provider.ID)
		w := httptest.NewRecorder()
		h.AccountLoginHandler(false).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/account/login", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("login status=%d body=%s", w.Code, w.Body.String())
		}
		displayed := strings.Contains(w.Body.String(), "Google Login")
		if displayed != enabled {
			t.Fatalf("enabled=%v displayed=%v", enabled, displayed)
		}
		if enabled && !strings.Contains(w.Body.String(), "/tenant/upstream/"+provider.ID+"/start?") {
			t.Fatal("enabled provider has no issuer-prefixed login link")
		}
		if enabled && !strings.Contains(w.Body.String(), "/tenant/upstream/"+provider.ID+"/callback") {
			t.Fatal("enabled provider has no issuer-prefixed callback")
		}
	}
	t.Run("SixAdditionalProviders", func(t *testing.T) {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/auth/v1/providers/catalog", nil))
		var presets []upstreamprovider.ProviderPreset
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &presets) != nil {
			t.Fatal("catalog unavailable")
		}
		if len(presets) != 45 {
			t.Fatalf("catalog preset count=%d", len(presets))
		}
		saved := request
		defer func() { request = saved }()
		for _, name := range []string{"trakt", "linear", "monday", "vk", "vkid", "mailcow"} {
			t.Run(name, func(t *testing.T) {
				var preset upstreamprovider.ProviderPreset
				for _, row := range presets {
					if row.ID == name {
						preset = row
					}
				}
				if !preset.Supported {
					t.Fatal("provider not selectable")
				}
				if preset.Instance {
					preset.Issuer = "https://mail.example.test"
					preset.AuthorizationEndpoint = preset.Issuer + "/oauth/authorize"
					preset.TokenEndpoint = preset.Issuer + "/oauth/token"
					preset.UserinfoEndpoint = preset.Issuer + "/oauth/profile"
				}
				secret := "test-secret"
				request = upstreamprovider.ProviderRequest{Name: preset.Name + " Additional", Typ: preset.Typ,
					Issuer: preset.Issuer, AuthorizationEndpoint: preset.AuthorizationEndpoint,
					TokenEndpoint: preset.TokenEndpoint, UserinfoEndpoint: preset.UserinfoEndpoint,
					ClientID: "test-client", ClientSecret: &secret, Scope: preset.Scope, UsePKCE: preset.UsePKCE,
					ClientSecretBasic: preset.ClientSecretBasic, ClientSecretPost: preset.ClientSecretPost}
				if preset.PublicClient {
					request.ClientSecret = nil
				}
				created := mutate(t, http.MethodPost, "/auth/v1/providers/create")
				var row upstreamprovider.ProviderResponse
				if json.Unmarshal(created.Body.Bytes(), &row) != nil || row.ID == "" {
					t.Fatal("missing created provider")
				}
				for _, enabled := range []bool{true, false} {
					request.Enabled = enabled
					mutate(t, http.MethodPut, "/auth/v1/providers/"+row.ID)
					if enabled {
						cfg, _, err := registry.RuntimeConfig(t.Context(), row.ID)
						if err != nil || !strings.HasPrefix(cfg.RuntimeVersion, "profile-v1/"+name+"/") {
							t.Fatalf("missing subject contract: %v", err)
						}
					}
					page := httptest.NewRecorder()
					h.AccountLoginHandler(false).ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/account/login", nil))
					if page.Code != http.StatusOK || strings.Contains(page.Body.String(), request.Name) != enabled {
						t.Fatalf("login button not consistent with enabled=%v", enabled)
					}
				}

			})
		}
	})
	t.Run("AdminBrowser", func(t *testing.T) {
		ui, err := admin.NewUI(func(http.ResponseWriter, *http.Request, bool) bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		ui.SetIssuer("http://localhost/tenant")
		ui.SetCSRFTokenProvider(func(w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"test-csrf"}`))
			return true
		})
		if err := sharedUI.BindAssets(mux); err != nil {
			t.Fatal(err)
		}
		mux.Handle("/auth/v1/admin/", ui)
		mux.Handle("/auth/v1/branding/{name}", branding.BrandAssetHandler())
		mux.Handle("/auth/v1/theme/global.css", branding.GlobalCSSHandler())
		server := httptest.NewServer(http.StripPrefix("/tenant", mux))
		defer server.Close()
		ctx := testbrowser.Start(t)
		var valid bool
		if err := chromedp.Do(ctx,
			chromedp.Navigate(server.URL+"/tenant/auth/v1/admin/login-providers"),
			chromedp.WaitVisible(chromedp.CSS("#app table")), testbrowser.Evaluate(`document.querySelector('#app').textContent.includes('Google Login') && !!document.querySelector('a[href="/tenant/auth/v1/admin/login-providers"]')`, &valid),
		); err != nil || !valid {
			t.Fatalf("list/navigation: valid=%v err=%v", valid, err)
		}
		for _, viewport := range []struct{ width, height int64 }{{1280, 844}, {390, 844}} {
			if err := chromedp.Do(ctx,
				chromedp.EmulateViewport(viewport.width, viewport.height),
				chromedp.Navigate(server.URL+"/tenant/auth/v1/admin/login-providers/"+provider.ID+"/edit"),
				chromedp.WaitVisible(chromedp.CSS("#app input[type=password]")), testbrowser.Evaluate(`document.querySelector('#app form') !== null && document.querySelector('#app input[type=password]').value === '' && document.querySelector('#app input[type=password]').dataset.slot === 'input' && document.querySelector('#app').textContent.includes('/tenant/upstream/') && document.documentElement.scrollWidth <= innerWidth`, &valid),
			); err != nil || !valid {
				t.Fatalf("edit viewport %dx%d: valid=%v err=%v", viewport.width, viewport.height, valid, err)
			}
		}
		if err := chromedp.Do(ctx,
			chromedp.Navigate(server.URL+"/tenant/auth/v1/admin/login-providers/new"),
			chromedp.WaitVisible(chromedp.CSS("#login-provider-type")), testbrowser.Evaluate(`document.querySelector('#login-provider-type').options.length === 5 && document.querySelector('#login-provider-preset').options.length === 46 && ['trakt','linear','monday','vk','vkid','mailcow'].every(id => [...document.querySelector('#login-provider-preset').options].some(option => option.value === id && !option.disabled)) && document.documentElement.scrollWidth <= innerWidth`, &valid),
		); err != nil || !valid {
			t.Fatalf("new provider types: valid=%v err=%v", valid, err)
		}
		if err := chromedp.Do(ctx, testbrowser.Evaluate(`(() => {
				const preset=document.querySelector('#login-provider-preset');preset.value='mailcow';preset.dispatchEvent(new Event('change'));
				const issuer=document.querySelector('#login-provider-issuer');issuer.value='https://mail.example.test';issuer.dispatchEvent(new Event('change'));
				return document.querySelector('#login-provider-token-endpoint').value==='https://mail.example.test/oauth/token' && document.querySelector('#login-provider-userinfo-endpoint').value==='https://mail.example.test/oauth/profile' && document.querySelector('#login-provider-auto-link').disabled;
			})()`, &valid),
		); err != nil || !valid {
			t.Fatalf("mailcow browser setup: valid=%v err=%v", valid, err)
		}
		// Use the served module and real registry API to create and activate a provider.
		if _, err := chromedp.RunResponse(ctx,
			chromedp.Evaluate[chromedp.Void](`(() => {
				const type = document.querySelector('#login-provider-preset');
				type.value = 'google'; type.dispatchEvent(new Event('change'));
				document.querySelector('#login-provider-name').value = 'Browser Google';
				document.querySelector('#login-provider-client-id').value = 'browser-google-client';
				document.querySelector('#login-provider-secret').value = 'browser-test-secret';
				document.querySelector('#login-provider-enabled').checked = true;
				document.querySelector('#login-provider-form').requestSubmit();
			})()`),
		); err != nil {
			t.Fatalf("create navigation: %v", err)
		}
		if err := chromedp.Do(ctx,
			chromedp.WaitVisible(chromedp.CSS("#login-provider-secret")), testbrowser.Evaluate(`document.querySelector('#login-provider-secret').value === '' && !document.querySelector('#app').innerHTML.includes('browser-test-secret')`, &valid),
		); err != nil || !valid {
			t.Fatalf("create via browser: valid=%v err=%v", valid, err)
		}
		for _, enabled := range []bool{false, true} {
			setEnabled := `document.querySelector('#login-provider-enabled').checked = false; document.querySelector('#login-provider-form').requestSubmit()`
			if enabled {
				setEnabled = strings.Replace(setEnabled, "= false", "= true", 1)
			}
			if err := chromedp.Do(ctx,
				chromedp.Evaluate[chromedp.Void](setEnabled),
				chromedp.Poll[chromedp.Void](`document.querySelector('#login-provider-result').classList.contains('success') && !document.querySelector('#login-provider-save').disabled`, chromedp.WithPollingTimeout(5*time.Second)),
			); err != nil {
				var detail string
				_ = chromedp.Do(ctx, testbrowser.Evaluate(`JSON.stringify({result:document.querySelector('#login-provider-result')?.textContent,invalid:[...document.querySelectorAll('#app input:invalid')].map(x=>({id:x.id,value:x.type==='password'?'[redacted]':x.value})),submit:typeof document.querySelector('#login-provider-form')?.onsubmit})`, &detail))
				t.Fatalf("save enabled=%v: %v; %s", enabled, err, detail)
			}
			w := httptest.NewRecorder()
			h.AccountLoginHandler(false).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/account/login", nil))
			if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "Browser Google") != enabled {
				t.Fatalf("browser save enabled=%v not reflected on login page (status=%d)", enabled, w.Code)
			}
		}
	})
}

func TestLoginProviderDisplayOrder(t *testing.T) {
	db, keys := providerRegistryTestDB(t)
	registry, err := upstreamprovider.NewRegistryStore(db, providerRegistryTestKeyring(t))
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i, name := range []string{"Google", "Naver", "VK ID"} {
		id, err := upstreamprovider.GenerateProviderID()
		if err != nil {
			t.Fatal(err)
		}
		req := drtValidRequest()
		req.Name = name
		req.Enabled = i != 1
		if _, err := registry.CreateAuthorized(t.Context(), id, "order-create-"+id, req, keys, nil); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	mux := http.NewServeMux()
	handler, err := upstreamprovider.NewRegistryHandler(registry, keys, func(w http.ResponseWriter, r *http.Request, mutation bool) bool {
		if mutation && r.Header.Get("X-CSRF-Token") != "csrf" {
			w.WriteHeader(403)
			return false
		}
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	mountProviderRegistryRoutes(mux, handler)
	body, _ := json.Marshal(map[string]any{"ids": []string{ids[2], ids[1], ids[0]}})
	for _, csrf := range []string{"", "csrf"} {
		r := httptest.NewRequest(http.MethodPut, "/auth/v1/providers/order", bytes.NewReader(body))
		r.Header.Set("X-CSRF-Token", csrf)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		want := 403
		if csrf != "" {
			want = 204
		}
		if w.Code != want {
			t.Fatalf("order status=%d body=%s", w.Code, w.Body.String())
		}
	}
	providers, err := loginProviderCatalog(t.Context(), registry, nil, nil, "http://localhost")
	if err != nil {
		t.Fatal(err)
	}
	if len(providers) != 2 || providers[0].ID != ids[2] || providers[1].ID != ids[0] {
		t.Fatalf("login order=%#v", providers)
	}
}

func TestLoginProviderCatalogPrefersUploadedProviderLogo(t *testing.T) {
	db, keys := providerRegistryTestDB(t)
	registry, err := upstreamprovider.NewRegistryStore(db, providerRegistryTestKeyring(t))
	if err != nil {
		t.Fatal(err)
	}
	logos, err := branding.NewProviderLogoStore(db)
	if err != nil {
		t.Fatal(err)
	}
	const id = "demo-provider"
	request := drtValidRequest()
	request.Name = "Demo Provider"
	request.Issuer = "https://demo.invalid"
	request.AuthorizationEndpoint = request.Issuer + "/authorize"
	request.TokenEndpoint = request.Issuer + "/token"
	request.UserinfoEndpoint = request.Issuer + "/userinfo"
	if _, err := registry.CreateAuthorized(t.Context(), id, "create-demo-provider", request, keys, nil); err != nil {
		t.Fatal(err)
	}
	catalog := func() login.UpstreamProvider {
		t.Helper()
		providers, err := loginProviderCatalog(t.Context(), registry, logos, nil, "https://issuer.invalid/tenant")
		if err != nil {
			t.Fatal(err)
		}
		if len(providers) != 1 {
			t.Fatalf("provider count=%d want 1", len(providers))
		}
		return providers[0]
	}
	if provider := catalog(); provider.LogoURL != "" {
		t.Fatalf("absent logo URL=%q want monogram fallback", provider.LogoURL)
	}

	handler, err := branding.NewProviderLogoHandler(logos, keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := testActualMux(t, handler)
	token := providerLogoTestKey(t, keys)
	put := httptest.NewRecorder()
	mux.ServeHTTP(put, providerLogoMultipartUpload(t, "/auth/v1/providers/"+id+"/img", "image/png", testProviderLogoPNG(t), id, token))
	if put.Code != http.StatusOK {
		t.Fatalf("upload status=%d body=%q", put.Code, put.Body.String())
	}
	stored, err := registry.Get(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Issuer != request.Issuer || stored.AuthorizationEndpoint != request.AuthorizationEndpoint || stored.TokenEndpoint != request.TokenEndpoint || stored.UserinfoEndpoint != request.UserinfoEndpoint {
		t.Fatalf("upload changed provider endpoints: %#v", stored)
	}
	logo, err := logos.Find(t.Context(), id, "small")
	if err != nil {
		t.Fatal(err)
	}
	if provider := catalog(); provider.LogoURL != "/tenant/auth/v1/providers/"+id+"/img?updated="+strconv.FormatInt(logo.Updated, 10) {
		t.Fatalf("uploaded logo URL=%q", provider.LogoURL)
	}

	deleteReq := httptest.NewRequest(http.MethodDelete, "/auth/v1/providers/"+id+"/img", nil)
	deleteReq.Header.Set("Authorization", "API-Key "+token)
	deleted := httptest.NewRecorder()
	mux.ServeHTTP(deleted, deleteReq)
	if deleted.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%q", deleted.Code, deleted.Body.String())
	}
	if provider := catalog(); provider.LogoURL != "" {
		t.Fatalf("deleted logo URL=%q want monogram fallback", provider.LogoURL)
	}
}
