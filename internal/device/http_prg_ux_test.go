package device

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDeviceVerificationPRGAndCompletionUX(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		action   string
		lang     string
		wantText string
	}{
		{"approve_en", "approve", "en", "Device approved"},
		{"deny_en", "deny", "en", "Device denied"},
		{"approve_ko", "approve", "ko", "기기가 승인되었습니다."},
		{"deny_ko", "deny", "ko", "기기 요청을 거부했습니다."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, store, _ := testStore(t)
			now := deviceHTTPTestNow
			h := testDeviceHandler(t, store, func(*http.Request, string, []string) error { return nil }, testSubject("user-1", false))
			h.now = func() time.Time { return now }

			grant, err := store.Create(ctx, "client-1", []string{"openid"}, now)
			if err != nil {
				t.Fatal(err)
			}

			// GET review page exposes relative data-expires-in-ms, matching CSRF MaxAge, hyphenated XXXX-XXXX value, and external script.
			unhyphenated := strings.ToLower(NormalizeUserCode(grant.UserCode))
			getReq := httptest.NewRequest(http.MethodGet, verificationPath+"?user_code="+url.QueryEscape(unhyphenated), nil)
			getReq.Header.Set("Accept-Language", tc.lang)
			getResp := httptest.NewRecorder()
			h.ServeHTTP(getResp, getReq)
			if getResp.Code != http.StatusOK {
				t.Fatalf("GET review=%d", getResp.Code)
			}
			reviewBody := getResp.Body.String()
			wantExpiry := `data-expires-in-ms="` + strconv.FormatInt(grant.ExpiresAt.Sub(now).Milliseconds(), 10) + `"`
			wantCode := `value="` + grant.UserCode + `"`
			for _, want := range []string{wantExpiry, wantCode, `/auth/v1/ui/device-verify.js`, `id="device-expiry-countdown"`, `id="device-expiry-status" class="auth-error" role="alert" hidden`} {
				if !strings.Contains(reviewBody, want) {
					t.Fatalf("review page missing %q", want)
				}
			}
			if getResp.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("review Cache-Control=%q", getResp.Header().Get("Cache-Control"))
			}
			if cookies := getResp.Result().Cookies(); len(cookies) != 1 || cookies[0].MaxAge != int(DefaultExpiry/time.Second) {
				t.Fatalf("review CSRF cookie MaxAge mismatch: %+v", cookies)
			}

			// Extract CSRF cookie & token.
			csrfCookie, csrf := verificationCSRF(t, h, grant.UserCode)

			// POST returns 303 PRG redirect with cleared CSRF cookie and 60s signed result cookie.
			postReq := formRequest(http.MethodPost, verificationPath, url.Values{"user_code": {grant.UserCode}, "csrf_token": {csrf}, "action": {tc.action}})
			postReq.AddCookie(csrfCookie)
			postResp := httptest.NewRecorder()
			h.ServeHTTP(postResp, postReq)
			if postResp.Code != http.StatusSeeOther || postResp.Header().Get("Location") != verificationPath+"?done=1" {
				t.Fatalf("POST=%d location=%q", postResp.Code, postResp.Header().Get("Location"))
			}
			if postResp.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("POST Cache-Control=%q", postResp.Header().Get("Cache-Control"))
			}
			var resultCookie *http.Cookie
			var csrfCleared bool
			for _, c := range postResp.Result().Cookies() {
				if c.Name == csrfCookieName && c.MaxAge < 0 {
					csrfCleared = true
				}
				if c.Name == resultCookieName {
					resultCookie = c
				}
			}
			if !csrfCleared || resultCookie == nil || !resultCookie.HttpOnly || !resultCookie.Secure || resultCookie.SameSite != http.SameSiteLaxMode || resultCookie.MaxAge != resultCookieMaxAge {
				t.Fatalf("cookies csrfCleared=%t result=%+v", csrfCleared, resultCookie)
			}

			// GET ?done=1 renders non-error completion UI and survives refresh within 60s.
			for attempt := 0; attempt < 2; attempt++ {
				doneReq := httptest.NewRequest(http.MethodGet, verificationPath+"?done=1", nil)
				doneReq.Header.Set("Accept-Language", tc.lang)
				doneReq.AddCookie(resultCookie)
				doneResp := httptest.NewRecorder()
				h.ServeHTTP(doneResp, doneReq)
				if doneResp.Code != http.StatusOK {
					t.Fatalf("attempt %d GET done=%d", attempt, doneResp.Code)
				}
				if doneResp.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("done Cache-Control=%q", doneResp.Header().Get("Cache-Control"))
				}
				csp := doneResp.Header().Get("Content-Security-Policy")
				if !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "form-action 'none'") {
					t.Fatalf("unexpected completion CSP=%q", csp)
				}
				body := doneResp.Body.String()
				wantStatusClass := `class="auth-sample-status"`
				if tc.action == "approve" {
					wantStatusClass = `class="auth-sample-status auth-sample-approved"`
				}
				for _, want := range []string{`class="auth-complete"`, `class="auth-actions"`, `<p id="device-status" ` + wantStatusClass + ` role="status">` + tc.wantText + `</p>`, `id="device-close-btn"`, `id="device-account-link"`, `data-auto-close="3"`, `/auth/v1/ui/device-verify.js`} {
					if !strings.Contains(body, want) {
						t.Fatalf("attempt %d completion missing %q in %s", attempt, want, body)
					}
				}
				if strings.Contains(body, `class="auth-error"`) {
					t.Fatalf("completion page should not use auth-error: %s", body)
				}
			}

			// After 60s expiry, GET ?done=1 falls back to expired terminal state and clears cookie.
			now = now.Add(time.Duration(resultCookieMaxAge+1) * time.Second)
			expReq := httptest.NewRequest(http.MethodGet, verificationPath+"?done=1", nil)
			expReq.Header.Set("Accept-Language", tc.lang)
			expReq.AddCookie(resultCookie)
			expResp := httptest.NewRecorder()
			h.ServeHTTP(expResp, expReq)
			if expResp.Code != http.StatusOK {
				t.Fatalf("expired done=%d", expResp.Code)
			}
			expBody := expResp.Body.String()
			wantExpired := "This request has already been completed or has expired."
			if tc.lang == "ko" {
				wantExpired = "이미 처리되었거나 만료된 요청입니다."
			}
			if !strings.Contains(expBody, wantExpired) || strings.Contains(expBody, `data-auto-close=`) {
				t.Fatalf("unexpected expired body: %s", expBody)
			}
			cleared := false
			for _, c := range expResp.Result().Cookies() {
				if c.Name == resultCookieName && c.MaxAge < 0 {
					cleared = true
				}
			}
			if !cleared {
				t.Fatal("expired result cookie was not cleared")
			}
		})
	}
}

func TestDeviceVerificationDoneQuerySecurityAndEdgeCases(t *testing.T) {
	t.Parallel()
	ctx, store, _ := testStore(t)
	h := testDeviceHandler(t, store, func(*http.Request, string, []string) error { return nil }, headerSubject)

	// Invalid query combinations rejected.
	for _, bad := range []string{
		verificationPath + "?done=2",
		verificationPath + "?done=1&user_code=ABCD-EFGH",
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, bad, nil))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("path=%q status=%d want=400", bad, w.Code)
		}
	}

	// Code-entry page does not include script-src 'self'.
	entryResp := httptest.NewRecorder()
	h.ServeHTTP(entryResp, httptest.NewRequest(http.MethodGet, verificationPath, nil))
	if entryResp.Code != http.StatusOK || strings.Contains(entryResp.Header().Get("Content-Security-Policy"), "script-src") {
		t.Fatalf("entry page status=%d csp=%q", entryResp.Code, entryResp.Header().Get("Content-Security-Policy"))
	}

	// Unauthenticated GET ?done=1 redirects to login and does not render completion state.
	unauth := testDeviceHandler(t, store, func(*http.Request, string, []string) error { return nil }, nil)
	unauthResp := httptest.NewRecorder()
	unauth.ServeHTTP(unauthResp, httptest.NewRequest(http.MethodGet, verificationPath+"?done=1", nil))
	if unauthResp.Code != http.StatusSeeOther || !strings.Contains(unauthResp.Header().Get("Location"), "/oidc/device/login") {
		t.Fatalf("unauth done status=%d location=%q", unauthResp.Code, unauthResp.Header().Get("Location"))
	}

	// Forged / unsigned / in-window tampered cookies are rejected and cleared.
	inWindowExp := strconv.FormatInt(deviceHTTPTestNow.UTC().Add(30*time.Second).Unix(), 10)
	for _, cookieVal := range []string{"", "approved:" + inWindowExp, "approved:" + inWindowExp + ":badmac", "approved:9999999999:badmac", "invalid:123:abc"} {
		r := httptest.NewRequest(http.MethodGet, verificationPath+"?done=1", nil)
		if cookieVal != "" {
			r.AddCookie(&http.Cookie{Name: resultCookieName, Value: cookieVal})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "This request has already been completed or has expired.") || strings.Contains(w.Body.String(), "Device approved") {
			t.Fatalf("cookieVal=%q status=%d body=%s", cookieVal, w.Code, w.Body.String())
		}
	}

	// Cross-session replay: result cookie issued to user-1 is rejected when presented by user-2.
	grant, err := store.Create(ctx, "client-1", []string{"openid"}, deviceHTTPTestNow)
	if err != nil {
		t.Fatal(err)
	}
	csrfCookie, csrf := verificationCSRF(t, h, grant.UserCode)
	postResp := httptest.NewRecorder()
	h.ServeHTTP(postResp, decisionForm(grant, csrfCookie, csrf, "approve", "user-1", "192.0.2.81:4000"))
	if postResp.Code != http.StatusSeeOther {
		t.Fatalf("approve status=%d", postResp.Code)
	}
	var user1Cookie *http.Cookie
	for _, c := range postResp.Result().Cookies() {
		if c.Name == resultCookieName {
			user1Cookie = c
		}
	}
	if user1Cookie == nil {
		t.Fatal("missing result cookie")
	}
	replayReq := httptest.NewRequest(http.MethodGet, verificationPath+"?done=1", nil)
	replayReq.Header.Set("X-Test-Subject", "user-2")
	replayReq.AddCookie(user1Cookie)
	replayResp := httptest.NewRecorder()
	h.ServeHTTP(replayResp, replayReq)
	if replayResp.Code != http.StatusOK || !strings.Contains(replayResp.Body.String(), "This request has already been completed or has expired.") || strings.Contains(replayResp.Body.String(), "Device approved") {
		t.Fatalf("cross-session replay leaked status: %d %s", replayResp.Code, replayResp.Body.String())
	}

	// Issuer with non-empty path prefix preserves prefix in 303 Location and script src.
	prefixed, err := NewHandler(store, "https://id.example.test/auth", func(*http.Request, string, []string) error { return nil }, testSubject("user-1", false))
	if err != nil {
		t.Fatal(err)
	}
	prefixed.now = func() time.Time { return deviceHTTPTestNow }
	prefixedGrant, err := store.Create(ctx, "client-1", []string{"openid"}, deviceHTTPTestNow)
	if err != nil {
		t.Fatal(err)
	}
	pCookie, pCSRF := verificationCSRF(t, prefixed, prefixedGrant.UserCode)
	pPost := formRequest(http.MethodPost, verificationPath, url.Values{"user_code": {prefixedGrant.UserCode}, "csrf_token": {pCSRF}, "action": {"approve"}})
	pPost.AddCookie(pCookie)
	pPostResp := httptest.NewRecorder()
	prefixed.ServeHTTP(pPostResp, pPost)
	if pPostResp.Code != http.StatusSeeOther || pPostResp.Header().Get("Location") != "/auth/oidc/device/verify?done=1" {
		t.Fatalf("prefixed POST=%d location=%q", pPostResp.Code, pPostResp.Header().Get("Location"))
	}
	pDone := httptest.NewRequest(http.MethodGet, verificationPath+"?done=1", nil)
	for _, c := range pPostResp.Result().Cookies() {
		if c.MaxAge >= 0 {
			pDone.AddCookie(c)
		}
	}
	pDoneResp := httptest.NewRecorder()
	prefixed.ServeHTTP(pDoneResp, pDone)
	if pDoneResp.Code != http.StatusOK || !strings.Contains(pDoneResp.Body.String(), `<script defer src="/auth/auth/v1/ui/device-verify.js"></script>`) {
		t.Fatalf("prefixed done=%d body=%s", pDoneResp.Code, pDoneResp.Body.String())
	}
}
