package login

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func consentInteractionToken(t *testing.T, location string) string {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	if u.Path != "/auth/consent" {
		t.Fatalf("redirect path=%q location=%q", u.Path, location)
	}
	token := u.Query().Get("interaction")
	if token == "" {
		t.Fatalf("missing interaction in %q", location)
	}
	return token
}

func consentGET(t *testing.T, h *Handler, cookie *http.Cookie, token string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, consentIssuerPath(h.issuer)+"?interaction="+url.QueryEscape(token), nil)
	request.AddCookie(cookie)
	recorder := httptest.NewRecorder()
	h.Consent(recorder, request)
	return recorder
}

func TestConsentScreenRequiredForConfiguredClientAndGrantIsReused(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	if err := h.oauth.SetConsentClients([]string{"browser-client"}); err != nil {
		t.Fatal(err)
	}
	cookie := authenticatedCookie(t, h)
	authorize := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil)
	authorize.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.Authorize(response, authorize)
	if response.Code != http.StatusFound && response.Code != http.StatusSeeOther {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	token := consentInteractionToken(t, response.Header().Get("Location"))
	page := consentGET(t, h, cookie, token)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "browser-client") || !strings.Contains(page.Body.String(), "goauthy.read") {
		t.Fatalf("status=%d body=%s", page.Code, page.Body.String())
	}
	csrf := fedCMCSRFPattern.FindStringSubmatch(page.Body.String())
	if len(csrf) != 2 {
		t.Fatalf("missing csrf token in %s", page.Body.String())
	}
	form := url.Values{"interaction": {token}, "csrf_token": {csrf[1]}, "decision": {"approve"}}.Encode()
	post := httptest.NewRequest(http.MethodPost, consentIssuerPath(h.issuer), strings.NewReader(form))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Sec-Fetch-Site", "same-origin")
	post.AddCookie(cookie)
	approved := httptest.NewRecorder()
	h.Consent(approved, post)
	if (approved.Code != http.StatusFound && approved.Code != http.StatusSeeOther) || !strings.HasPrefix(approved.Header().Get("Location"), "http://localhost/callback?") || !strings.Contains(approved.Header().Get("Location"), "code=") {
		t.Fatalf("status=%d location=%q body=%s", approved.Code, approved.Header().Get("Location"), approved.Body.String())
	}
	covered, err := h.oauth.ConsentCovers(context.Background(), "user-1", "browser-client", []string{"goauthy.read", "offline_access"})
	if err != nil || !covered {
		t.Fatalf("stored grant covered=%v err=%v", covered, err)
	}
	// The stored grant removes the second prompt for the same scopes.
	second := authorizedRequest(h, cookie)
	if (second.Code != http.StatusFound && second.Code != http.StatusSeeOther) || strings.Contains(second.Header().Get("Location"), "/auth/consent") || !strings.Contains(second.Header().Get("Location"), "code=") {
		t.Fatalf("second status=%d location=%q body=%s", second.Code, second.Header().Get("Location"), second.Body.String())
	}
	// Revocation makes the next authorization prompt again.
	if err := h.oauth.RevokeConsent(context.Background(), "user-1", "browser-client"); err != nil {
		t.Fatal(err)
	}
	third := authorizedRequest(h, cookie)
	if (third.Code != http.StatusFound && third.Code != http.StatusSeeOther) || !strings.Contains(third.Header().Get("Location"), "/auth/consent") {
		t.Fatalf("third status=%d location=%q body=%s", third.Code, third.Header().Get("Location"), third.Body.String())
	}
}

func TestConsentDenialReturnsAccessDenied(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	if err := h.oauth.SetConsentClients([]string{"browser-client"}); err != nil {
		t.Fatal(err)
	}
	cookie := authenticatedCookie(t, h)
	response := authorizedRequest(h, cookie)
	if response.Code != http.StatusFound && response.Code != http.StatusSeeOther {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	token := consentInteractionToken(t, response.Header().Get("Location"))
	page := consentGET(t, h, cookie, token)
	csrf := fedCMCSRFPattern.FindStringSubmatch(page.Body.String())
	if page.Code != http.StatusOK || len(csrf) != 2 {
		t.Fatalf("status=%d body=%s", page.Code, page.Body.String())
	}
	form := url.Values{"interaction": {token}, "csrf_token": {csrf[1]}, "decision": {"deny"}}.Encode()
	post := httptest.NewRequest(http.MethodPost, consentIssuerPath(h.issuer), strings.NewReader(form))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Sec-Fetch-Site", "same-origin")
	post.AddCookie(cookie)
	denied := httptest.NewRecorder()
	h.Consent(denied, post)
	location := denied.Header().Get("Location")
	if (denied.Code != http.StatusFound && denied.Code != http.StatusSeeOther) || !strings.HasPrefix(location, "http://localhost/callback?") || !strings.Contains(location, "error=access_denied") {
		t.Fatalf("status=%d location=%q body=%s", denied.Code, location, denied.Body.String())
	}
	covered, err := h.oauth.ConsentCovers(context.Background(), "user-1", "browser-client", []string{"goauthy.read"})
	if err != nil || covered {
		t.Fatalf("denied request stored a grant covered=%v err=%v", covered, err)
	}
}

func TestConsentPromptNoneReturnsConsentRequired(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	if err := h.oauth.SetConsentClients([]string{"browser-client"}); err != nil {
		t.Fatal(err)
	}
	cookie := authenticatedCookie(t, h)
	values := authorizeValues()
	values.Set("prompt", "none")
	request := httptest.NewRequest(http.MethodGet, authorizePath+"?"+values.Encode(), nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.Authorize(response, request)
	location := response.Header().Get("Location")
	if (response.Code != http.StatusFound && response.Code != http.StatusSeeOther) || !strings.Contains(location, "error=consent_required") {
		t.Fatalf("status=%d location=%q body=%s", response.Code, location, response.Body.String())
	}
}

func authorizedRequest(h *Handler, cookie *http.Cookie) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.Authorize(response, request)
	return response
}
