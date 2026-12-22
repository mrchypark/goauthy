package login

import (
	"context"
	"github.com/mrchypark/goauthy/internal/branding"
)

// LoginBranding is display-only data; authentication fields and actions remain server-owned.
type LoginBranding struct {
	Name            string
	LogoURL         string
	LogoDarkURL     string
	FaviconURL      string
	English, Korean branding.LoginCopy
	Screens         map[string]map[string]branding.ScreenCopy
}

// ScreenText returns the configured copy override for lang/screenID/field, or
// fallback when no override is configured.
func (b LoginBranding) ScreenText(lang, screenID, field, fallback string) string {
	if len(b.Screens) == 0 {
		return fallback
	}
	a := branding.LoginAppearance{Screens: b.Screens}
	if v := a.ScreenCopyFor(lang, screenID, field); v != "" {
		return v
	}
	return fallback
}

func (h *Handler) SetLoginBrandingResolver(resolve func(context.Context, string) (LoginBranding, error)) {
	h.loginBrandingResolver = resolve
}

func (h *Handler) resolveBranding(ctx context.Context, id string) (LoginBranding, error) {
	if h.loginBrandingResolver == nil {
		return LoginBranding{Name: "GoAuthy"}, nil
	}
	return h.loginBrandingResolver(ctx, id)
}

// Management copy describes the server-owned account flow, independently of
// product/client branding. It does not grant administrator privileges.
func managementLoginBranding(brand LoginBranding) LoginBranding {
	if brand.Name == "" {
		brand.Name = "GoAuthy"
	}
	brand.English = branding.LoginCopy{Title: brand.Name + " management sign-in", Description: "Sign in to access your account and management pages. Start product sign-in from the product itself.", Button: "Continue to account management"}
	brand.Korean = branding.LoginCopy{Title: brand.Name + " 관리 로그인", Description: "계정 및 관리 화면에 접근하기 위한 로그인입니다. 제품을 이용하려면 해당 제품에서 로그인을 시작하세요.", Button: "계정·관리 화면으로 계속"}
	return brand
}
