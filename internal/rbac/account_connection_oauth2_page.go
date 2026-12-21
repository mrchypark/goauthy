package rbac

import (
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/i18n"
	"github.com/mrchypark/goauthy/internal/saas"
	"github.com/mrchypark/goauthy/internal/ui"
)

var oauth2CompletionPage = template.Must(template.Must(ui.NewTemplates("oauth2-complete")).Parse(`<!doctype html>
<html lang="{{.Language}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{{if eq .Language "ko"}}연결 저장됨{{else}}Connection saved{{end}} · {{if .Brand.Name}}{{.Brand.Name}}{{else}}GoAuthy{{end}}</title>{{template "goauthy-head" .BasePath}}<link rel="stylesheet" href="{{.BasePath}}/auth/v1/theme/global.css"><link rel="stylesheet" href="{{.BasePath}}/auth/v1/branding/brand.css"><link rel="stylesheet" href="{{.CSS}}">{{if .Brand.ThemeURL}}<link rel="stylesheet" href="{{.BasePath}}{{.Brand.ThemeURL}}">{{end}}</head>
<body class="auth-page"><header class="auth-topbar"><a class="auth-brand" href="{{.Account}}">{{template "goauthy-brand" (dict "Base" .BasePath "LogoURL" .Brand.LogoURL "LogoDarkURL" .Brand.LogoDarkURL "Name" .Brand.Name)}}</a></header><main id="oauth2-complete" class="auth-panel"><h1>{{if eq .Language "ko"}}연결 저장됨{{else}}Connection saved{{end}}</h1>{{$message := "Your connection was saved. Using this service requires separate explicit approval."}}{{if eq .Language "ko"}}{{$message = "연결이 저장되었습니다. 이 서비스를 사용하려면 별도의 명시적 승인이 필요합니다."}}{{end}}{{template "alert" (dict "Content" $message)}}<p>{{if eq .Language "ko"}}원래 탭으로 돌아가거나 계정으로 계속하세요.{{else}}Return to the original tab, or continue to your account.{{end}}</p>{{$accountLabel := "Return to account"}}{{if eq .Language "ko"}}{{$accountLabel = "계정으로 돌아가기"}}{{end}}{{template "button" (dict "ID" "oauth2-account-link" "Href" .Account "Rel" "noreferrer" "Label" $accountLabel "Variant" "default")}}</main></body></html>`))

type oauth2CompletionPageData struct {
	CSS, Account, Language string
	BasePath               string
	Brand                  branding.Brand
}

func wantsOAuth2CompletionPage(r *http.Request) bool {
	return len(r.Header.Values("Sec-Fetch-Mode")) == 1 && r.Header.Get("Sec-Fetch-Mode") == "navigate" &&
		len(r.Header.Values("Sec-Fetch-Dest")) == 1 && r.Header.Get("Sec-Fetch-Dest") == "document"
}

func (h *Handler) renderOAuth2CompletionPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	language := i18n.UILanguageFromRequest(r)
	w.Header().Set("Content-Language", language)
	w.Header().Add("Vary", "Accept-Language")
	w.Header().Add("Vary", "Cookie")
	issuerURL, _ := url.Parse(h.issuer)
	_ = oauth2CompletionPage.Execute(w, oauth2CompletionPageData{BasePath: strings.TrimRight(issuerURL.Path, "/"), CSS: h.issuer + "/account/account.css", Account: h.issuer + "/account", Language: language, Brand: branding.ResolveOptional(r.Context(), h.brand)})
}

func (h *Handler) writeOAuth2Completion(w http.ResponseWriter, r *http.Request, status saas.OAuth2ConnectionStatus) {
	if wantsOAuth2CompletionPage(r) {
		h.renderOAuth2CompletionPage(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(status)
}
