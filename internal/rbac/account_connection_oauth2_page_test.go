package rbac

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/saas"
)

func TestWantsOAuth2CompletionPage(t *testing.T) {
	t.Parallel()
	for name, setup := range map[string]func(*http.Request){
		"single matching values": func(r *http.Request) {
			r.Header.Set("Sec-Fetch-Mode", "navigate")
			r.Header.Set("Sec-Fetch-Dest", "document")
		},
		"omitted": func(r *http.Request) {},
		"duplicate": func(r *http.Request) {
			r.Header.Add("Sec-Fetch-Mode", "navigate")
			r.Header.Add("Sec-Fetch-Mode", "navigate")
			r.Header.Set("Sec-Fetch-Dest", "document")
		},
		"mixed": func(r *http.Request) {
			r.Header.Set("Sec-Fetch-Mode", "cors")
			r.Header.Set("Sec-Fetch-Dest", "document")
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/callback?state=secret&code=secret", nil)
			setup(r)
			want := name == "single matching values"
			if got := wantsOAuth2CompletionPage(r); got != want {
				t.Fatalf("wants page=%v, want %v", got, want)
			}
		})
	}
}

func TestRenderOAuth2CompletionPageEscapesFixedAccountPath(t *testing.T) {
	t.Parallel()
	h := &Handler{issuer: `https://issuer.example/<script>alert("x")</script>`}
	w := httptest.NewRecorder()
	h.renderOAuth2CompletionPage(w, httptest.NewRequest(http.MethodGet, "/callback", nil))
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, `id="oauth2-complete"`) || !strings.Contains(body, `id="oauth2-account-link"`) {
		t.Fatalf("unexpected page: status=%d body=%s", w.Code, body)
	}
	if strings.Contains(body, "state=secret") || strings.Contains(body, "code=secret") || strings.Contains(body, "<script>") {
		t.Fatalf("page reflected secret or unescaped issuer: %s", body)
	}
	if !strings.Contains(body, "https://issuer.example/%3cscript%3ealert%28%22x%22%29%3c/script%3e/account") {
		t.Fatalf("escaped fixed account path missing: %s", body)
	}
	if got := w.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("frame policy=%q", got)
	}
	if got := w.Header().Get("Content-Security-Policy"); got != "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" {
		t.Fatalf("csp=%q", got)
	}
}

func TestRenderOAuth2CompletionPageUsesSelectedLocale(t *testing.T) {
	t.Parallel()
	h := &Handler{issuer: "https://issuer.example"}
	r := httptest.NewRequest(http.MethodGet, "/callback", nil)
	r.AddCookie(&http.Cookie{Name: "goauthy_ui_locale", Value: "ko"})
	w := httptest.NewRecorder()
	h.renderOAuth2CompletionPage(w, r)
	if w.Header().Get("Content-Language") != "ko" || !strings.Contains(w.Body.String(), "연결 저장됨") || !strings.Contains(w.Body.String(), "계정으로 돌아가기") {
		t.Fatalf("language=%q body=%s", w.Header().Get("Content-Language"), w.Body.String())
	}
}

func TestWriteOAuth2CompletionJSONCompatibility(t *testing.T) {
	t.Parallel()
	r := httptest.NewRequest(http.MethodGet, "/callback?state=secret&code=secret", nil)
	w := httptest.NewRecorder()
	want := saas.OAuth2ConnectionStatus{Connected: true, AccountID: "account", Scopes: []string{"openid"}}
	(&Handler{issuer: "https://issuer.example"}).writeOAuth2Completion(w, r, want)
	var got saas.OAuth2ConnectionStatus
	if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK || got.Connected != want.Connected || got.AccountID != want.AccountID || len(got.Scopes) != 1 || got.Scopes[0] != "openid" {
		t.Fatalf("status=%d body=%s decoded=%+v", w.Code, w.Body.String(), got)
	}
}

func TestElyOAuth2CompletionUsesIssuerAssetsWithoutScripts(t *testing.T) {
	h := &Handler{issuer: "https://issuer.example.test/tenant"}
	w := httptest.NewRecorder()
	h.renderOAuth2CompletionPage(w, httptest.NewRequest(http.MethodGet, "/account/connections/oauth2/callback", nil))
	body := w.Body.String()
	for _, want := range []string{`href="/tenant/auth/v1/ui/app.css?v=`, `href="/tenant/auth/v1/ui/brand.css?v=`, `href="https://issuer.example.test/tenant/account/account.css"`, `class="ui-alert"`, `id="oauth2-account-link"`, `rel="noreferrer"`, `href="https://issuer.example.test/tenant/account"`, `requires separate explicit approval`} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, forbidden := range []string{"<script", "<form", "hx-"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("unexpected %s", forbidden)
		}
	}
	if w.Header().Get("Content-Security-Policy") != "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" {
		t.Fatal("completion CSP changed")
	}
}

func TestOAuth2CompletionRendersBrandLogo(t *testing.T) {
	h := &Handler{
		issuer: "https://issuer.example.test/tenant",
		brand: func(context.Context) (branding.Brand, error) {
			return branding.Brand{Name: "Acme ID", LogoURL: "/auth/v1/branding/logo?updated=5", ThemeURL: "/auth/v1/branding/theme.css?v=5"}, nil
		},
	}
	w := httptest.NewRecorder()
	h.renderOAuth2CompletionPage(w, httptest.NewRequest(http.MethodGet, "/account/connections/oauth2/callback", nil))
	body := w.Body.String()
	for _, want := range []string{
		`src="/tenant/auth/v1/branding/logo?updated=5"`,
		`alt="Acme ID"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %s in %s", want, body)
		}
	}
	if strings.Contains(body, `href="/tenant/auth/v1/branding/theme.css?v=5"`) {
		t.Fatalf("oauth2 completion must use native elysdui theme instead of server ThemeURL: %s", body)
	}
}
