package logincollection

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/device"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/goauthy/internal/upstreamprovider"
	"github.com/mrchypark/rhiza"
)

func TestDeviceProviderStartRequiresTrustedProviderAndTableReview(t *testing.T) {
	s, ctx := testStore(t)
	in := emailCollection()
	enabled := true
	in.OIDCEnabled = &enabled
	in.ProviderIDs = []string{"google", "github"}
	in.TrustedMFAProviderIDs = []string{"google"}
	if _, err := s.CreateDefinition(ctx, in, allowAll()); err != nil {
		t.Fatal(err)
	}
	u, err := s.Register(ctx, "members", RegistrationInput{Identifier: "provider-device@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Device"}})
	if err != nil {
		t.Fatal(err)
	}
	login, err := s.Authenticate(ctx, "members", u.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "provider-device-client", SQL: `INSERT INTO managed_oauth_clients(id,generation,revision,enabled,deleted,metadata_json,force_mfa) VALUES('provider-device','generation',1,1,0,'{"user_table_id":"members"}',1)`}); err != nil {
		t.Fatal(err)
	}
	ds := device.NewStore(s.db)
	grant, err := ds.CreateWithBinding(ctx, "provider-device", []string{"openid"}, device.ClientBinding{ID: "provider-device", Generation: "generation", Revision: 1, UserTableID: "members"}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(s, "https://id.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	h.oidc.source = testOIDCSource{provider: OIDCProviderConfig{Info: ProviderInfo{ID: "google", Name: "Google"}, Config: upstreamprovider.Config{Kind: upstreamprovider.ProviderKindOIDC, Issuer: "https://idp.example.test", AuthorizationEndpoint: "https://idp.example.test/authorize", TokenEndpoint: "https://idp.example.test/token", JWKSURI: "https://idp.example.test/jwks", ClientID: "client", Scopes: []string{"openid"}}}}
	h.oidc.transactions = &memoryTransactionStore{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/user-tables/{collection}/device/provider/{provider}/start", h.DeviceProviderStart(ds))
	mux.HandleFunc("GET /auth/user-tables/{collection}/account", h.DeviceAccountPage(ds))
	for _, tc := range []struct {
		name, provider, code string
		session              bool
		status               int
	}{
		{"trusted", "google", grant.UserCode, true, 302},
		{"untrusted", "github", grant.UserCode, true, 404},
		{"no session", "google", grant.UserCode, false, 401},
		{"unavailable code", "google", "AAAA-BBBB", true, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "https://id.example.test/auth/user-tables/members/device/provider/"+tc.provider+"/start?user_code="+url.QueryEscape(tc.code), nil)
			if tc.session {
				r.AddCookie(&http.Cookie{Name: h.sessionCookieName("members"), Value: login.Token})
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			continuation := cookieValue(w.Result().Cookies(), deviceContinuationCookie+"members")
			if tc.status == 302 {
				if continuation != device.NormalizeUserCode(grant.UserCode) || !strings.HasPrefix(w.Header().Get("Location"), "https://idp.example.test/authorize?") {
					t.Fatalf("continuation=%q location=%q", continuation, w.Header().Get("Location"))
				}
			} else if continuation != "" {
				t.Fatal("denied start created continuation")
			}
		})
	}
	r := httptest.NewRequest("GET", "https://id.example.test/auth/user-tables/members/account?device_return=cancel", nil)
	r.AddCookie(&http.Cookie{Name: h.sessionCookieName("members"), Value: login.Token})
	r.AddCookie(&http.Cookie{Name: deviceContinuationCookie + "members", Value: grant.UserCode})
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("return account=%d location=%s", w.Code, w.Header().Get("Location"))
	}
	cleared := false
	for _, c := range w.Result().Cookies() {
		if c.Name == deviceContinuationCookie+"members" && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("return account did not clear pending review")
	}
}
