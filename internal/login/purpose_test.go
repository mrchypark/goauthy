package login

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/oauth"
)

func TestAuthenticationPurposeIsServerOwned(t *testing.T) {
	h := testHandler(t)
	h.SetLoginBrandingResolver(func(context.Context, string) (LoginBranding, error) {
		return LoginBranding{Name: "GOID", English: branding.LoginCopy{Title: "Product welcome", Description: "Product sign-in copy"}, Korean: branding.LoginCopy{Title: "제품 환영", Description: "제품 로그인 설명"}}, nil
	})
	for _, tc := range []struct {
		name, action, language, want, absent string
		status                               int
	}{
		{"management", "/account/login", "en", "GoAuthy management sign-in", "Product sign-in copy", 0},
		{"management Korean", "/account/login", "ko", "GoAuthy 관리 로그인", "제품 로그인 설명", 0},
		{"management retry", "/account/login", "ko", "계정·관리용 로그인", "제품 로그인 설명", 401},
		{"service cannot spoof purpose", "/auth/login", "ko", "서비스 로그인", "계정·관리용 로그인", 0},
		{"service retry", "/auth/login", "en", "Service sign-in", "management sign-in", 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", tc.action+"?management=true", nil)
			r.Header.Set("Accept-Language", tc.language)
			w := httptest.NewRecorder()
			h.renderAuthenticationPage(w, r, oauth.AuthorizationRequest{ClientID: "ORBIT", RedirectURI: "https://orbit.example.test/app/callback"}, loginPageData{Action: tc.action, ClientID: "ORBIT", Status: tc.status})
			if !strings.Contains(w.Body.String(), tc.want) || strings.Contains(w.Body.String(), tc.absent) {
				t.Fatalf("purpose missing or mixed: %s", w.Body.String())
			}
			wantContext := "login-client-context"
			if tc.action == "/account/login" {
				wantContext = "login-management-context"
			}
			if !strings.Contains(w.Body.String(), `id="`+wantContext+`"`) {
				t.Fatal("purpose context missing")
			}
		})
	}
}
