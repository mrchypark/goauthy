package ui

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

func TestProviderButtonsAreLabeledLocalAndEscaped(t *testing.T) {
	tpl, err := NewTemplates("providers")
	if err != nil {
		t.Fatal(err)
	}
	type provider struct{ ID, Name, LogoURL, CallbackURI string }
	for _, count := range []int{0, 1, 4, 5, 45} {
		for _, language := range []string{"en", "ko"} {
			t.Run(fmt.Sprintf("%d/%s", count, language), func(t *testing.T) {
				providers := make([]provider, count)
				for i := range providers {
					providers[i] = provider{ID: fmt.Sprintf("provider%d", i), Name: `Company "<script>alert(1)</script>`, CallbackURI: "https://auth.example/tenant/callback"}
				}
				if count > 0 {
					providers[0].Name = "Google"
					providers[0].LogoURL = ProviderLogoURL("/tenant", "google")
				}
				var out bytes.Buffer
				if err := tpl.ExecuteTemplate(&out, "login-providers", map[string]any{"Providers": providers, "Language": language, "IssuerPath": "/tenant", "Interaction": "bound-interaction"}); err != nil {
					t.Fatal(err)
				}
				body := out.String()
				if count == 0 {
					if strings.TrimSpace(body) != "" {
						t.Fatal("empty catalog rendered controls")
					}
					return
				}
				if strings.Contains(body, "<script>") || strings.Contains(body, "onclick=") {
					t.Fatal("provider display name became active HTML")
				}
				if count > 1 && (!strings.Contains(body, `data-i18n-provider="Company &#34;&lt;script&gt;alert(1)&lt;/script&gt;"`) || !strings.Contains(body, `class="provider-button__monogram">C</span>`)) {
					t.Fatal("generic provider name was not escaped with its fallback monogram")
				}
				if strings.Contains(body, "<details") != (count > 4) {
					t.Fatal("provider overflow control is inconsistent")
				}
				want := "Continue with Google"
				if language == "ko" {
					want = "Google로 계속하기"
				}
				if !strings.Contains(body, want) {
					t.Fatal("missing localized action label")
				}
				links, images := 0, 0
				z := html.NewTokenizer(strings.NewReader(body))
				for z.Next() != html.ErrorToken {
					token := z.Token()
					if token.Type != html.StartTagToken && token.Type != html.SelfClosingTagToken {
						continue
					}
					attrs := map[string]string{}
					for _, a := range token.Attr {
						attrs[a.Key] = a.Val
					}
					if token.Data == "a" {
						links++
						if !strings.HasPrefix(attrs["href"], "/tenant/upstream/provider") || !strings.Contains(attrs["href"], "interaction=bound-interaction") || attrs["data-slot"] != "button" {
							t.Fatal("provider start contract changed")
						}
					}
					if token.Data == "img" {
						images++
						if attrs["src"] != "/tenant/auth/v1/ui/providers/google-signin.png" || attrs["alt"] != "" || attrs["width"] != "18" {
							t.Fatal("provider logo is remote, redundant, or incorrectly sized")
						}
					}
				}
				if links != count || images != 1 {
					t.Fatalf("rendered links=%d images=%d", links, images)
				}
			})
		}
	}
}

func TestProviderPresentation(t *testing.T) {
	for _, tc := range []struct {
		name, logoURL, wantName, wantBrand, wantLogo string
		demo                                         bool
	}{
		{name: "Google (Demo)", logoURL: ProviderLogoURL("/tenant", "google"), wantName: "Google", wantBrand: "google", wantLogo: ProviderLogoURL("/tenant", "google"), demo: true},
		{name: "Apple (Demo)", logoURL: ProviderLogoURL("/tenant", "apple"), wantName: "Apple", wantBrand: "apple", wantLogo: ProviderLogoURL("/tenant", "apple"), demo: true},
		{name: "Apple", logoURL: "/uploaded-button.png", wantName: "Apple", wantBrand: "apple", wantLogo: "/uploaded-button.png"},
		{name: "Google", wantName: "Google", wantBrand: "google"},
		{name: "Apple", wantName: "Apple", wantBrand: "apple"},
		{name: "Naver", wantName: "Naver", wantBrand: "naver"},
		{name: "Google", logoURL: "/uploaded-logo.svg", wantName: "Google", wantBrand: "google", wantLogo: "/uploaded-logo.svg"},
		{name: "Naver (Demo)", logoURL: "/uploaded-wordmark.svg", wantName: "Naver", wantBrand: "naver", wantLogo: "/uploaded-wordmark.svg", demo: true},
		{name: "Google (demo)", logoURL: ProviderLogoURL("/tenant", "google"), wantName: "Google (demo)", wantLogo: ProviderLogoURL("/tenant", "google")},
		{name: `Company "<script>alert(1)</script>`, wantName: `Company "<script>alert(1)</script>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := providerPresentation(tc.name, tc.logoURL, "/tenant")
			if got["Name"] != tc.wantName || got["Demo"] != tc.demo || got["Brand"] != tc.wantBrand || got["LogoURL"] != tc.wantLogo {
				t.Fatalf("presentation=%#v", got)
			}
		})
	}
}

func TestProviderButtonsRenderDemoNamesSafely(t *testing.T) {
	tpl, err := NewTemplates("providers")
	if err != nil {
		t.Fatal(err)
	}
	type provider struct{ ID, Name, LogoURL, CallbackURI string }
	providers := []provider{
		{ID: "google", Name: "Google (Demo)", LogoURL: ProviderLogoURL("/tenant", "google"), CallbackURI: "https://auth.example/tenant/callback"},
		{ID: "apple", Name: "Apple (Demo)", LogoURL: ProviderLogoURL("/tenant", "apple"), CallbackURI: "https://auth.example/tenant/callback"},
		{ID: "unknown", Name: `Company "<script>alert(1)</script>`, CallbackURI: "https://auth.example/tenant/callback"},
	}
	var out bytes.Buffer
	if err := tpl.ExecuteTemplate(&out, "login-providers", map[string]any{"Providers": providers, "Language": "ko", "IssuerPath": "/tenant", "Interaction": "bound-interaction"}); err != nil {
		t.Fatal(err)
	}
	body := out.String()
	for _, want := range []string{
		`data-provider-brand="google"`, `data-provider-brand="apple"`, `Google로 계속하기`, `Apple로 계속하기`,
		`src="/tenant/auth/v1/ui/providers/apple.svg"`, `class="provider-button__monogram">C</span>`,
		`class="provider-demo-note"`, `외부 로그인은 화면 확인용 데모입니다. 실제 로그인은 서비스 계정을 이용하세요.`,
		`data-i18n-provider="Company &#34;&lt;script&gt;alert(1)&lt;/script&gt;"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
	if strings.Count(body, `class="provider-demo-note"`) != 1 || strings.Contains(body, "Google (Demo)로 계속하기") || strings.Contains(body, "Apple (Demo)로 계속하기") || strings.Contains(body, `<script>`) {
		t.Fatalf("unsafe or repeated demo presentation: %s", body)
	}
}

func TestProviderLogoAssetsStayWithinIssuer(t *testing.T) {
	mux := http.NewServeMux()
	if err := BindAssets(mux); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"google", "github", "vkid", "naver", "apple", "linear", "mailcow"} {
		path := ProviderLogoURL("/tenant", id)
		if !strings.HasPrefix(path, "/tenant/auth/v1/ui/providers/") {
			t.Fatalf("missing local logo for %s", id)
		}
		w := httptest.NewRecorder()
		http.StripPrefix("/tenant", mux).ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		contentType := "image/svg+xml"
		if id == "naver" || id == "google" {
			contentType = "image/png"
		}
		if w.Code != 200 || w.Header().Get("Content-Type") != contentType || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("logo %s: %d %v", id, w.Code, w.Header())
		}
	}
	for _, id := range []string{"", "unknown", "../google", "google.svg", "https://other.example/logo"} {
		if ProviderLogoURL("", id) != "" {
			t.Fatalf("untrusted logo identifier accepted: %q", id)
		}
	}
	if ProviderLogoURL("https://other.example", "google") != "" {
		t.Fatal("remote issuer asset base accepted")
	}
}

func TestProviderArtworkLicenseIsBundled(t *testing.T) {
	mux := http.NewServeMux()
	if err := BindAssets(mux); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, AssetPath+"providers/LICENSE-PocketBase.txt", nil))
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(w.Body.String(), "Copyright (c) 2022 - present, Gani Georgiev") || !strings.Contains(w.Body.String(), "Permission is hereby granted") {
		t.Fatal("provider artwork license notice missing from distributed assets")
	}
}
