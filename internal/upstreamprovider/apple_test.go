package upstreamprovider

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestAppleFormPostRestoresRegisteredCallbackOnly(t *testing.T) {
	const id = "AbCdEfGhIjKlMnOpQrStUvWx"
	const callback = "https://local.example/tenant/upstream/" + id + "/callback"
	p := catalogPreset(t, "apple")
	h := &Handler{configs: map[string]Config{id: presetConfig(p)}, linkCallbacks: map[string]string{id: callback}, localLogin: &LocalLoginHooks{}}
	r := httptest.NewRequest(http.MethodPost, "/upstream/"+id+"/callback", strings.NewReader("state=bound-state&code=apple-code&user=%7B%22admin%22%3Atrue%7D&redirect_uri=https%3A%2F%2Fevil.example"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("providerID", id)
	w := httptest.NewRecorder()
	h.CombinedCallbackHandler().ServeHTTP(w, r)
	target, err := url.Parse(w.Header().Get("Location"))
	if err != nil || w.Code != http.StatusSeeOther || target.Scheme+"://"+target.Host+target.Path != callback || target.Query().Get("state") != "bound-state" || target.Query().Get("code") != "apple-code" {
		t.Fatalf("form-post bridge status=%d target=%v err=%v", w.Code, target, err)
	}
	if target.Query().Get("user") != "" || target.Query().Get("redirect_uri") != "" || w.Header().Get("Referrer-Policy") != "no-referrer" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("bridge trusted unverified form data or exposed a referrer")
	}
	// Bridging proves no identity. Without the bound state cookie the normal
	// callback must reject the request before invoking any token exchanger.
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, target.String(), nil)
	r.SetPathValue("providerID", id)
	h.LocalCallbackHandler().ServeHTTP(w, r)
	if w.Code == http.StatusOK || w.Code == http.StatusNoContent {
		t.Fatalf("unbound Apple response authenticated: %d", w.Code)
	}
	for _, cookie := range w.Result().Cookies() {
		if cookie.Value != "" && cookie.MaxAge >= 0 {
			t.Fatal("unbound Apple response created a session cookie")
		}
	}
	for _, body := range []string{"state=a&state=b&code=c", "state=a", "state=&code=b", "state=a&code=b&error=access_denied", "state=a&error=access_denied", "state=a&code=" + strings.Repeat("x", 17000)} {
		w = httptest.NewRecorder()
		r = httptest.NewRequest(http.MethodPost, "/upstream/"+id+"/callback", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetPathValue("providerID", id)
		h.CombinedCallbackHandler().ServeHTTP(w, r)
		if w.Code == http.StatusSeeOther {
			t.Fatalf("invalid Apple form was accepted: %s", body)
		}
		if w.Header().Get("Set-Cookie") != "" || w.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatal("Apple POST rejection changed cookies or exposed a referrer")
		}
	}
	h.configs[id] = presetConfig(catalogPreset(t, "google"))
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "/upstream/"+id+"/callback", strings.NewReader("state=a&code=b"))
	r.SetPathValue("providerID", id)
	h.CombinedCallbackHandler().ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatal("form_post bridge was enabled for a different provider")
	}
}

func TestAppleClientSecretJWTRequest(t *testing.T) {
	p := catalogPreset(t, "apple")
	jwt := strings.Repeat("a", 300) + ".payload.signature"
	req := ProviderRequest{Name: p.Name, Typ: p.Typ, Issuer: p.Issuer, AuthorizationEndpoint: p.AuthorizationEndpoint,
		TokenEndpoint: p.TokenEndpoint, UserinfoEndpoint: p.UserinfoEndpoint, JWKS: p.JWKS,
		Scope: p.Scope, ClientID: "apple-client", ClientSecret: &jwt}
	if err := req.Validate(); err != nil {
		t.Fatal(err)
	}
	req.Issuer = "https://different.example"
	if err := req.Validate(); err == nil {
		t.Fatal("Apple-specific secret/userinfo allowance escaped its issuer boundary")
	}
}

func TestAppleSignedEmailVerificationRepresentations(t *testing.T) {
	for _, value := range []string{`true`, `false`, `"true"`, `"false"`} {
		claims, err := decodeIDTokenClaims([]byte(`{"iss":"https://appleid.apple.com","sub":"apple-user","aud":"client","email_verified":` + value + `}`))
		if err != nil || claims.EmailVerified == nil || *claims.EmailVerified != strings.Contains(value, "true") {
			t.Fatalf("Apple email_verified=%s: claims=%+v err=%v", value, claims, err)
		}
	}
	for _, payload := range []string{
		`{"iss":"https://different.example","aud":"client","email_verified":"true"}`,
		`{"iss":"https://appleid.apple.com","aud":"client","email_verified":"yes"}`,
		`{"iss":"https://appleid.apple.com","aud":"client","email_verified":1}`,
	} {
		if _, err := decodeIDTokenClaims([]byte(payload)); err == nil {
			t.Fatalf("accepted invalid email verification: %s", payload)
		}
	}
}
