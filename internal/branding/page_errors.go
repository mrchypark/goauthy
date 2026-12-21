package branding

import (
	"context"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/mrchypark/goauthy/internal/i18n"
	"github.com/mrchypark/goauthy/internal/ui"
)

var errorPage = template.Must(template.Must(ui.NewTemplates("page-error")).Parse(`<!doctype html><html lang="{{.Language}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.BrandName}}</title>{{template "goauthy-head" .Base}}<link rel="stylesheet" href="{{.Base}}/auth/v1/theme/global.css">{{if .ThemeURL}}<link rel="stylesheet" href="{{.ThemeURL}}">{{end}}</head><body class="auth-page"><header><a class="auth-brand" href="{{.Base}}/">{{template "goauthy-brand" (dict "Base" "" "LogoURL" .LogoURL "LogoDarkURL" .LogoDarkURL "Name" .BrandName)}}</a></header><main class="auth-panel">{{template "badge" (dict "Text" .Status "Variant" "secondary")}}<h1>{{if eq .Language "ko"}}계속할 수 없습니다{{else}}Unable to continue{{end}}</h1><p>{{if eq .Language "ko"}}입력 내용과 로그인 상태를 확인하세요. 요청이 만료되었다면 시작한 앱에서 다시 진행하세요. 이미 제출한 작업은 결과를 확인한 뒤 다시 시도하세요.{{else}}Check your details and sign-in status. If the request expired, restart from the app where you began. Check the outcome before repeating an action already submitted.{{end}}</p><nav class="home-links">{{$loginLabel := "Account sign-in"}}{{$homeLabel := "Home"}}{{if eq .Language "ko"}}{{$loginLabel = "계정 로그인"}}{{$homeLabel = "홈으로"}}{{end}}{{template "button" (dict "Href" (printf "%s/account/login" .Base) "Label" $loginLabel "Variant" "outline" "Size" "sm")}} {{template "button" (dict "Href" (printf "%s/" .Base) "Label" $homeLabel "Variant" "ghost" "Size" "sm")}}</nav></main></body></html>`))

// BrowserPageErrors gives plain authentication errors a safe exit. API clients,
// redirects and existing HTML errors retain their original responses.
func BrowserPageErrors(issuer string, next http.Handler) http.Handler {
	return BrowserPageErrorsWithBrand(issuer, next, nil)
}

// BrowserPageErrorsWithBrand applies only the server-configured global brand
// to generic browser errors; request parameters never select their branding.
func BrowserPageErrorsWithBrand(issuer string, next http.Handler, resolve func(context.Context) (Brand, error)) http.Handler {
	u, _ := url.Parse(issuer)
	base := strings.TrimRight(u.EscapedPath(), "/")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/login", "/auth/profile", "/account/login", "/account", "/oidc/authorize", "/oidc/logout", "/oidc/device/login", "/oidc/device/verify", "/account/connection-login":
		default:
			next.ServeHTTP(w, r)
			return
		}
		if !strings.Contains(r.Header.Get("Accept"), "text/html") {
			next.ServeHTTP(w, r)
			return
		}
		out := &pageErrorWriter{ResponseWriter: w}
		next.ServeHTTP(out, r)
		if out.status == 0 {
			return
		}
		language := i18n.UILanguageFromRequest(r)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Del("Content-Length")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Language", language)
		w.Header().Add("Vary", "Cookie")
		w.Header().Add("Vary", "Accept-Language")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		brand := Brand{Name: "GoAuthy"}
		if resolve != nil {
			if configured, err := resolve(r.Context()); err == nil {
				brand = configured
				if brand.Name == "" {
					brand.Name = "GoAuthy"
				}
				brand.ThemeURL = pageAssetURL(base, brand.ThemeURL)
				brand.LogoURL = pageAssetURL(base, brand.LogoURL)
				brand.LogoDarkURL = pageAssetURL(base, brand.LogoDarkURL)
			}
		}
		w.WriteHeader(out.status)
		_ = errorPage.Execute(w, struct {
			Base, Language, BrandName, ThemeURL, LogoURL, LogoDarkURL string
			Status                                                    int
		}{base, language, brand.Name, brand.ThemeURL, brand.LogoURL, brand.LogoDarkURL, out.status})
	})
}

func pageAssetURL(base, path string) string {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return ""
	}
	return base + path
}

type pageErrorWriter struct {
	http.ResponseWriter
	status  int
	written bool
}

// Preserve response-controller capabilities used by delayed login failures.
func (w *pageErrorWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *pageErrorWriter) WriteHeader(status int) {
	if w.written {
		return
	}
	w.written = true
	if status >= 400 && !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
		w.status = status
		return
	}
	w.ResponseWriter.WriteHeader(status)
}
func (w *pageErrorWriter) Write(data []byte) (int, error) {
	if !w.written {
		w.WriteHeader(http.StatusOK)
	}
	if w.status != 0 {
		return len(data), nil
	}
	return w.ResponseWriter.Write(data)
}
