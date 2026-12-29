package login

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/credential"
	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/loginpolicy"
	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/passkey"
	"github.com/mrchypark/goauthy/internal/rbac"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestAuthorizeStoreErrorClassUsesFixedWrappedClassifications(t *testing.T) {
	const privateMarker = "private-storage-detail-should-not-escape"
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"commit unknown takes priority", errors.Join(fmt.Errorf("%s: %w", privateMarker, rhiza.ErrCommitUnknown), rhiza.ErrNotReady), "write_outcome_unknown"},
		{"not ready", fmt.Errorf("wrapped: %w", rhiza.ErrNotReady), "node_not_ready"},
		{"quorum unavailable", fmt.Errorf("wrapped: %w", rhiza.ErrQuorumUnavailable), "quorum_unavailable"},
		{"durability unavailable", fmt.Errorf("wrapped: %w", rhiza.ErrDurabilityUnavailable), "ack_durability_unavailable"},
		{"deadline", fmt.Errorf("wrapped: %w", context.DeadlineExceeded), "deadline"},
		{"canceled", fmt.Errorf("wrapped: %w", context.Canceled), "canceled"},
		{"unknown error", errors.New(privateMarker), "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := authorizeStoreErrorClass(tc.err)
			if got != tc.want || strings.Contains(got, privateMarker) {
				t.Fatalf("classification=%q want=%q", got, tc.want)
			}
		})
	}
}

func TestPasswordLoginRejectionLogsOnlyFixedDiagnostics(t *testing.T) {
	const privateMarker = "private-cookie-and-storage-detail"
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	h := testHandler(t)
	r := httptest.NewRequest(http.MethodPost, "/auth/v1/login", nil)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	r.AddCookie(&http.Cookie{Name: "session", Value: privateMarker})
	w := httptest.NewRecorder()
	h.Login(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-site login status=%d want=%d", w.Code, http.StatusForbidden)
	}

	logPasswordLoginRejection("interaction_load_failed", fmt.Errorf("%s: %w", privateMarker, rhiza.ErrDurabilityUnavailable))
	got := logs.String()
	for _, want := range []string{
		"operation=password_login",
		"reason=cross_site",
		"reason=interaction_load_failed",
		"error_class=ack_durability_unavailable",
		"error_type=*fmt.wrapError",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("diagnostic log missing %q", want)
		}
	}
	if strings.Contains(got, privateMarker) {
		t.Fatal("diagnostic log exposed cookie or storage error detail")
	}
}

func TestLoginCompletesAuthorizationAndRotatesSession(t *testing.T) {
	t.Parallel()
	h, db := testHandlerWithDB(t, false)
	if _, err := rbac.NewStore(db).EnsureBootstrapPrincipal(context.Background(), "user-1", []string{rbac.AdminRole}, nil); err != nil {
		t.Fatalf("assign admin role: %v", err)
	}
	get := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil)
	page := httptest.NewRecorder()
	h.Authorize(page, get)
	nonceMatches := regexp.MustCompile(`<script nonce="([^"]+)"`).FindAllStringSubmatch(page.Body.String(), -1)
	if len(nonceMatches) != 1 || nonceMatches[0][1] == "" {
		t.Fatalf("expected exactly one script nonce, got %d", len(nonceMatches))
	}
	nonce := nonceMatches[0][1]
	got := page.Header().Get("Content-Security-Policy")
	wantCSP := authorizationFormCSP(authorizeValues().Get("redirect_uri")) + "; script-src 'nonce-" + nonce + "'; connect-src 'self'"
	if got != wantCSP {
		t.Fatalf("authorization form policy=%q want=%q", got, wantCSP)
	}
	if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != "no-store" || !strings.Contains(page.Body.String(), `name="interaction"`) {
		t.Fatalf("authorize status=%d headers=%#v body=%s", page.Code, page.Header(), page.Body.String())
	}
	init := page.Result().Cookies()[0]
	interaction := interactionToken(t, page.Body.String())

	bad := postLogin(init, interaction, "alice", "wrong password")
	badResponse := httptest.NewRecorder()
	h.Login(badResponse, bad)
	if badResponse.Code != http.StatusUnauthorized || badResponse.Body.String() != "Invalid user credentials\n" {
		t.Fatalf("bad login status=%d body=%q", badResponse.Code, badResponse.Body.String())
	}
	unknown := postLogin(init, interaction, "nobody", "wrong password")
	unknownResponse := httptest.NewRecorder()
	h.Login(unknownResponse, unknown)
	if unknownResponse.Code != http.StatusUnauthorized || unknownResponse.Body.String() != badResponse.Body.String() {
		t.Fatalf("unknown login status=%d body=%q", unknownResponse.Code, unknownResponse.Body.String())
	}

	completed := httptest.NewRecorder()
	h.Login(completed, postLogin(init, interaction, "alice", "correct password"))
	location, err := url.Parse(completed.Header().Get("Location"))
	if err != nil || completed.Code != http.StatusSeeOther || location.Scheme+"://"+location.Host+location.Path != authorizeValues().Get("redirect_uri") || location.Query().Get("code") == "" || location.Query().Get("state") != strings.Repeat("s", 32) {
		t.Fatalf("login status=%d location=%q err=%v", completed.Code, completed.Header().Get("Location"), err)
	}
	rotated := completed.Result().Cookies()[0]
	if rotated.Value == init.Value || !rotated.HttpOnly || rotated.Secure {
		t.Fatalf("rotated cookie=%#v init=%#v", rotated, init)
	}
	replay := httptest.NewRecorder()
	h.Login(replay, postLogin(init, interaction, "alice", "correct password"))
	if replay.Code != http.StatusForbidden {
		t.Fatalf("replay status=%d body=%q", replay.Code, replay.Body.String())
	}
}

func TestHTMLLoginFailureKeepsOAuthInteractionForRetry(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	h.SetThemeURLResolver(func(_ context.Context, clientID string) (string, error) {
		if clientID != "browser-client" {
			t.Fatalf("theme client=%q", clientID)
		}
		return "/auth/v1/theme/browser-client.css?v=2", nil
	})
	h.SetLoginBrandingResolver(func(_ context.Context, clientID string) (LoginBranding, error) {
		if clientID != "browser-client" {
			t.Fatalf("branding client=%q", clientID)
		}
		return LoginBranding{Name: "Browser Client", LogoURL: "/auth/v1/clients/browser-client/logo?v=2", English: branding.LoginCopy{Description: "Sign in to Browser Client"}}, nil
	})
	h.SetClientNameResolver(func(_ context.Context, clientID string) (string, error) {
		if clientID != "browser-client" {
			t.Fatalf("client name client=%q", clientID)
		}
		return "Browser Client", nil
	})
	page := httptest.NewRecorder()
	h.Authorize(page, httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil))
	init := page.Result().Cookies()[0]
	interaction := interactionToken(t, page.Body.String())

	failedUsername := `<script>alert(1)</script>`
	failedRequest := postLogin(init, interaction, failedUsername, "wrong password")
	failedRequest.Header.Set("Accept", "text/html")
	failedRequest.Header.Set("Accept-Language", "ko")
	failed := httptest.NewRecorder()
	branding.BrowserPageErrors(h.issuer, http.HandlerFunc(h.Login)).ServeHTTP(failed, failedRequest)
	if failed.Code != http.StatusUnauthorized || !strings.HasPrefix(failed.Header().Get("Content-Type"), "text/html") || failed.Header().Get("Content-Language") != "ko" || failed.Header().Get("Location") != "" || len(failed.Result().Cookies()) != 0 {
		t.Fatalf("HTML failure status=%d headers=%v cookies=%#v", failed.Code, failed.Header(), failed.Result().Cookies())
	}
	for _, want := range []string{
		`id="login-error" class="auth-error" role="alert"`, `data-i18n="Login failed">로그인하지 못했습니다`,
		`aria-hidden="true">⚠</span>`, `data-i18n="Check your email/username or password">이메일/사용자 이름 또는 비밀번호를 확인하세요.`,
		`data-i18n="Repeated failed attempts add a security delay before the next response."`,
		`data-i18n="Check your email/username or password"`, `data-brand-ko="연결 서비스: Browser Client"`,
		`id="login-client-context"`, `data-i18n="Service sign-in">서비스 로그인</span>`, `data-i18n="Continue to">연결 서비스:</span> Browser Client</p>`,
		`data-login-progress hidden data-i18n="Signing in…">Signing in…</p>`,
		`method="post" action="/auth/login"`, `value="` + interaction + `"`,
		`href="/auth/v1/theme/browser-client.css?v=2"`,
		`src="/auth/v1/clients/browser-client/logo?v=2"`,
	} {
		if !strings.Contains(failed.Body.String(), want) {
			t.Errorf("retry page missing %q: %s", want, failed.Body.String())
		}
	}
	var submitButton string
	for _, tag := range regexp.MustCompile(`<button\b[^>]*>`).FindAllString(failed.Body.String(), -1) {
		if strings.Contains(tag, `type="submit"`) {
			submitButton = tag
			break
		}
	}
	if submitButton == "" || regexp.MustCompile(`\s(?:name|value)=`).MatchString(submitButton) {
		t.Fatalf("login submit button missing or has a named value: %q", submitButton)
	}
	if !strings.Contains(failed.Header().Get("Content-Security-Policy"), "form-action 'self' http://localhost") {
		t.Fatalf("retry CSP lost registered callback origin: %q", failed.Header().Get("Content-Security-Policy"))
	}
	if !strings.Contains(failed.Body.String(), `name="username" value="&lt;script&gt;alert(1)&lt;/script&gt;"`) || strings.Contains(failed.Body.String(), failedUsername) || strings.Contains(failed.Body.String(), "wrong password") || strings.Contains(failed.Body.String(), "Unable to continue") {
		t.Fatal("failed login did not safely retain only the submitted username")
	}
	if !strings.Contains(failed.Body.String(), "Check your email/username or password") {
		t.Fatal("failed login did not show the generic actionable error")
	}
	unknownRequest := postLogin(init, interaction, "nobody", "wrong password")
	unknownRequest.Header.Set("Accept", "text/html")
	unknownRequest.Header.Set("Accept-Language", "ko")
	unknown := httptest.NewRecorder()
	branding.BrowserPageErrors(h.issuer, http.HandlerFunc(h.Login)).ServeHTTP(unknown, unknownRequest)
	if unknown.Code != failed.Code || !strings.Contains(unknown.Body.String(), `name="username" value="nobody"`) || !strings.Contains(unknown.Body.String(), "Check your email/username or password") {
		t.Fatalf("unknown-user retry status=%d body=%s", unknown.Code, unknown.Body.String())
	}
	normalizeRetry := func(body string) string {
		body = regexp.MustCompile(`nonce="[^"]+"`).ReplaceAllString(body, `nonce="[nonce]"`)
		return regexp.MustCompile(`(<input\b[^>]*\bname="username"[^>]*\bvalue=")[^"]*(")`).ReplaceAllString(body, `${1}[username]${2}`)
	}
	failedBody, unknownBody := normalizeRetry(failed.Body.String()), normalizeRetry(unknown.Body.String())
	if failedBody != unknownBody {
		at := 0
		for at < len(failedBody) && at < len(unknownBody) && failedBody[at] == unknownBody[at] {
			at++
		}
		start, end := max(0, at-60), min(max(len(failedBody), len(unknownBody)), at+120)
		t.Fatalf("known and unknown-user retry pages differ beyond the username and per-response CSP nonce near %d: known=%q unknown=%q", at, failedBody[start:min(end, len(failedBody))], unknownBody[start:min(end, len(unknownBody))])
	}
	if _, err := h.browser.LoadAuthorizationInteractionReadOnly(context.Background(), init.Value, interaction); err != nil {
		t.Fatalf("failed login consumed interaction: %v", err)
	}

	completed := httptest.NewRecorder()
	h.Login(completed, postLogin(init, interaction, "alice", "correct password"))
	location, err := url.Parse(completed.Header().Get("Location"))
	if err != nil || completed.Code != http.StatusSeeOther || location.Scheme+"://"+location.Host+location.Path != authorizeValues().Get("redirect_uri") || location.Query().Get("state") != strings.Repeat("s", 32) || location.Query().Get("code") == "" || strings.Contains(location.Path, "dashboard") {
		t.Fatalf("OAuth login status=%d location=%q err=%v", completed.Code, completed.Header().Get("Location"), err)
	}
}

func TestBoundedLoginUsernamePreservesSupportedEmailLength(t *testing.T) {
	if got := boundedLoginUsername(strings.Repeat("x", 254)); got != strings.Repeat("x", 254) {
		t.Fatalf("supported maximum username was truncated to %d bytes", len(got))
	}
	if got := boundedLoginUsername(strings.Repeat("x", 255)); got != strings.Repeat("x", 254) {
		t.Fatalf("oversized username length=%d, want 254", len(got))
	}
}

func TestLoginPageLocalizesEachFailureStatus(t *testing.T) {
	for _, test := range []struct {
		status                             int
		titleKey, title, detailKey, detail string
		credentialGuidance                 bool
	}{
		{http.StatusUnauthorized, "Login failed", "로그인하지 못했습니다", "Check your email/username or password", "이메일/사용자 이름 또는 비밀번호를 확인하세요.", true},
		{http.StatusTooManyRequests, "Too many attempts", "시도 횟수가 많습니다.", "Please wait before trying again.", "잠시 후 다시 시도하세요.", false},
		{http.StatusServiceUnavailable, "Sign-in temporarily unavailable", "로그인 서비스를 일시적으로 사용할 수 없습니다.", "Please try again shortly.", "잠시 후 다시 시도하세요.", false},
	} {
		t.Run(strconv.Itoa(test.status), func(t *testing.T) {
			h := testHandler(t)
			request := httptest.NewRequest(http.MethodGet, authorizePath, nil)
			request.Header.Set("Accept-Language", "ko")
			response := httptest.NewRecorder()
			h.renderAuthenticationPage(response, request, oauth.AuthorizationRequest{ClientID: "browser-client", RedirectURI: "http://client.example/callback"}, loginPageData{Status: test.status})
			body := response.Body.String()
			if !strings.Contains(body, `role="alert"`) || !strings.Contains(body, `aria-hidden="true">⚠</span>`) ||
				!strings.Contains(body, `data-i18n="`+test.titleKey+`">`+test.title+`</strong>`) ||
				!strings.Contains(body, `data-i18n="`+test.detailKey+`">`+test.detail+`</span>`) {
				t.Fatalf("status %d error did not retain localized guidance: %s", test.status, response.Body.String())
			}
			if strings.Index(body, `id="login-error"`) > strings.Index(body, `name="password"`) ||
				strings.Contains(body, `data-i18n="Check your email/username or password"`) != test.credentialGuidance {
				t.Fatalf("status %d alert placement or guidance is incorrect: %s", test.status, body)
			}
		})
	}
}

func TestAuthorizeRendersSelectedLanguageAndMalformedFallback(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, language, want string
	}{
		{"korean", "ko-KR, en;q=0.8", `<html lang="ko">`},
		{"malformed fallback", "ko;q=bogus", `<html lang="en">`},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := testHandler(t)
			request := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil)
			request.Header.Set("Accept-Language", test.language)
			response := httptest.NewRecorder()
			h.Authorize(response, request)
			wantLanguage := "en"
			if test.name == "korean" {
				wantLanguage = "ko"
			}
			if response.Code != http.StatusOK || response.Header().Get("Content-Language") != wantLanguage || !strings.Contains(response.Header().Get("Vary"), "Accept-Language") || !strings.Contains(response.Body.String(), test.want) {
				t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
			}
			if test.name == "korean" && !strings.Contains(response.Body.String(), "로그인") {
				t.Fatalf("Korean page=%q", response.Body.String())
			}
		})
	}
}

func TestEnableFedCMIsHTTPSOnlyAndUsesSeparateCookie(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	if err := h.EnableFedCM(true); err == nil {
		t.Fatal("HTTP issuer enabled FedCM")
	}
	h.issuer = "https://issuer.example.test"
	if err := h.EnableFedCM(true); err != nil {
		t.Fatal(err)
	}
	cookie, err := h.fedCMSessionCookie(otherBrowserToken(), time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if cookie == nil || cookie.Name != browser.FedCMSessionCookieName || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteNoneMode || cookie.Path != "/" {
		t.Fatalf("FedCM cookie=%#v", cookie)
	}
	if err := h.EnableFedCM(false); err != nil {
		t.Fatal(err)
	}
	if cookie, err := h.fedCMSessionCookie(otherBrowserToken(), time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC)); err != nil || cookie != nil {
		t.Fatalf("disabled cookie=%#v err=%v", cookie, err)
	}
}

func TestCompleteExternalAuthenticationCompletesAndRejectsOldInit(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	init, _, digest := externalAuthorization(t, h)
	response := httptest.NewRecorder()
	h.CompleteExternalAuthentication(response, httptest.NewRequest(http.MethodGet, "/upstream/callback", nil), init.Value, digest, "user-1")
	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil || response.Code != http.StatusSeeOther || location.Query().Get("code") == "" {
		t.Fatalf("completion status=%d location=%q err=%v", response.Code, response.Header().Get("Location"), err)
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Value == init.Value {
		t.Fatalf("rotated cookies=%#v", cookies)
	}
	session, err := h.browser.LoadSession(context.Background(), cookies[0].Value)
	if err != nil || session.Subject != "user-1" || session.AuthenticationMethod != "external" {
		t.Fatalf("external session=%#v err=%v", session, err)
	}

	old := httptest.NewRecorder()
	h.CompleteExternalAuthentication(old, httptest.NewRequest(http.MethodGet, "/upstream/callback", nil), init.Value, digest, "user-1")
	if old.Code != http.StatusForbidden || old.Header().Get("Location") != "" {
		t.Fatalf("old init status=%d location=%q", old.Code, old.Header().Get("Location"))
	}
}

func TestPrepareExternalAuthenticationBindsCurrentInitSession(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	init, interaction, wantInteractionDigest := externalAuthorization(t, h)
	req := httptest.NewRequest(http.MethodGet, "/upstream/start", nil)
	req.AddCookie(init)
	sessionToken, sessionDigest, interactionDigest, err := h.PrepareExternalAuthentication(req, interaction)
	if err != nil || sessionToken != init.Value || interactionDigest != wantInteractionDigest || sessionDigest == sessionToken || len(sessionDigest) != 43 {
		t.Fatalf("session=%q digest=%q interaction=%q err=%v", sessionToken, sessionDigest, interactionDigest, err)
	}
	if _, err := h.browser.LoadAuthorizationInteractionReadOnly(context.Background(), init.Value, interaction); err != nil {
		t.Fatalf("prepare consumed interaction: %v", err)
	}
}

func TestPrepareExternalAuthenticationRejectsInvalidBindings(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request, *http.Cookie, string) string
	}{
		{name: "missing cookie", mutate: func(_ *http.Request, _ *http.Cookie, interaction string) string { return interaction }},
		{name: "wrong cookie", mutate: func(r *http.Request, cookie *http.Cookie, interaction string) string {
			r.AddCookie(&http.Cookie{Name: cookie.Name, Value: otherBrowserToken()})
			return interaction
		}},
		{name: "wrong peer", mutate: func(r *http.Request, cookie *http.Cookie, interaction string) string {
			r.AddCookie(cookie)
			r.RemoteAddr = "198.51.100.9:1234"
			return interaction
		}},
		{name: "wrong interaction", mutate: func(r *http.Request, cookie *http.Cookie, _ string) string {
			r.AddCookie(cookie)
			return otherBrowserToken()
		}},
		{name: "noncanonical interaction", mutate: func(r *http.Request, cookie *http.Cookie, interaction string) string {
			r.AddCookie(cookie)
			return interaction + "="
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			init, interaction, _ := externalAuthorization(t, h)
			req := httptest.NewRequest(http.MethodGet, "/upstream/start", nil)
			_, _, _, err := h.PrepareExternalAuthentication(req, tc.mutate(req, init, interaction))
			if !errors.Is(err, ErrExternalAuthentication) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	init, interaction, _ := externalAuthorization(t, h)
	if _, err := h.browser.ConsumeAuthorizationInteraction(context.Background(), init.Value, interaction); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/upstream/start", nil)
	req.AddCookie(init)
	if _, _, _, err := h.PrepareExternalAuthentication(req, interaction); !errors.Is(err, ErrExternalAuthentication) {
		t.Fatalf("consumed interaction err=%v", err)
	}
	authenticated := authenticatedCookie(t, h)
	req = httptest.NewRequest(http.MethodGet, "/upstream/start", nil)
	req.AddCookie(authenticated)
	if _, _, err := h.CurrentExternalInitSession(req); !errors.Is(err, ErrExternalAuthentication) {
		t.Fatalf("authenticated session err=%v", err)
	}
}

func TestCompleteExternalAuthenticationRejectsPreflightFailuresWithoutConsuming(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	for _, tc := range []struct {
		name    string
		subject string
		mutate  func(*http.Request, string, string) (string, string)
	}{
		{name: "wrong digest", subject: "user-1", mutate: func(_ *http.Request, token, _ string) (string, string) { return token, otherBrowserToken() }},
		{name: "wrong session", subject: "user-1", mutate: func(_ *http.Request, _ string, digest string) (string, string) {
			return otherBrowserToken(), digest
		}},
		{name: "wrong peer", subject: "user-1", mutate: func(r *http.Request, token, digest string) (string, string) {
			r.RemoteAddr = "198.51.100.9:1234"
			return token, digest
		}},
		{name: "disabled subject", subject: "user-disabled", mutate: func(_ *http.Request, token, digest string) (string, string) { return token, digest }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			init, _, digest := externalAuthorization(t, h)
			req := httptest.NewRequest(http.MethodGet, "/upstream/callback", nil)
			sessionToken, suppliedDigest := tc.mutate(req, init.Value, digest)
			failed := httptest.NewRecorder()
			h.CompleteExternalAuthentication(failed, req, sessionToken, suppliedDigest, tc.subject)
			if failed.Code != http.StatusForbidden && failed.Code != http.StatusUnauthorized {
				t.Fatalf("failure status=%d body=%q", failed.Code, failed.Body.String())
			}
			completed := httptest.NewRecorder()
			h.CompleteExternalAuthentication(completed, httptest.NewRequest(http.MethodGet, "/upstream/callback", nil), init.Value, digest, "user-1")
			if completed.Code != http.StatusSeeOther {
				t.Fatalf("preflight consumed interaction: status=%d body=%q", completed.Code, completed.Body.String())
			}
		})
	}
}

func TestCompleteExternalAuthenticationForceMFAAndReplay(t *testing.T) {
	t.Parallel()
	force := testHandlerWithForceMFA(t)
	init, _, digest := externalAuthorization(t, force)
	blocked := httptest.NewRecorder()
	force.CompleteExternalAuthentication(blocked, httptest.NewRequest(http.MethodGet, "/upstream/callback", nil), init.Value, digest, "user-1")
	if blocked.Code != http.StatusForbidden || blocked.Header().Get("Location") != "" || blocked.Header().Get("Set-Cookie") != "" {
		t.Fatalf("force MFA status=%d headers=%v", blocked.Code, blocked.Header())
	}
	if _, err := force.browser.LoadAuthorizationInteractionReadOnlyByDigest(context.Background(), init.Value, digest); err != nil {
		t.Fatalf("force MFA consumed interaction: %v", err)
	}

	h := testHandler(t)
	init, _, digest = externalAuthorization(t, h)
	start := make(chan struct{})
	responses := make(chan *httptest.ResponseRecorder, 2)
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			response := httptest.NewRecorder()
			h.CompleteExternalAuthentication(response, httptest.NewRequest(http.MethodGet, "/upstream/callback", nil), init.Value, digest, "user-1")
			responses <- response
		}()
	}
	close(start)
	wait.Wait()
	close(responses)
	winners := 0
	for response := range responses {
		if response.Code == http.StatusSeeOther && response.Header().Get("Location") != "" {
			winners++
			continue
		}
		if response.Code != http.StatusForbidden {
			t.Fatalf("replay status=%d body=%q", response.Code, response.Body.String())
		}
	}
	if winners != 1 {
		t.Fatalf("completion winners=%d", winners)
	}
}

func TestAuthorizeResourceFailureRedirectsOnlyToRegisteredCallback(t *testing.T) {
	t.Parallel()
	h := testHandler(t)

	registered := authorizeValues()
	registered.Set("resource", "https://unknown.example.test")
	registeredResponse := httptest.NewRecorder()
	h.Authorize(registeredResponse, httptest.NewRequest(http.MethodGet, authorizePath+"?"+registered.Encode(), nil))
	registeredLocation, err := url.Parse(registeredResponse.Header().Get("Location"))
	if err != nil || registeredResponse.Code != http.StatusSeeOther || registeredLocation.String() == "" || registeredLocation.Query().Get("error") != "invalid_target" || registeredLocation.Query().Get("state") != registered.Get("state") {
		t.Fatalf("registered callback response: status=%d location=%q err=%v", registeredResponse.Code, registeredResponse.Header().Get("Location"), err)
	}

	unregistered := authorizeValues()
	unregistered.Set("redirect_uri", "http://attacker.example.test/callback")
	unregistered.Set("resource", "https://unknown.example.test")
	unregisteredResponse := httptest.NewRecorder()
	h.Authorize(unregisteredResponse, httptest.NewRequest(http.MethodGet, authorizePath+"?"+unregistered.Encode(), nil))
	if unregisteredResponse.Code != http.StatusBadRequest || unregisteredResponse.Header().Get("Location") != "" {
		t.Fatalf("unregistered callback response: status=%d location=%q", unregisteredResponse.Code, unregisteredResponse.Header().Get("Location"))
	}

	missingPKCE := authorizeValues()
	missingPKCE.Del("code_challenge")
	missingPKCE.Del("code_challenge_method")
	missingPKCEResponse := httptest.NewRecorder()
	h.Authorize(missingPKCEResponse, httptest.NewRequest(http.MethodGet, authorizePath+"?"+missingPKCE.Encode(), nil))
	if missingPKCEResponse.Code != http.StatusBadRequest || missingPKCEResponse.Header().Get("Location") != "" {
		t.Fatalf("missing PKCE response: status=%d location=%q", missingPKCEResponse.Code, missingPKCEResponse.Header().Get("Location"))
	}
}

func TestLoginFailureDoesNotRevealOrConsumeInteraction(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	for _, tc := range []struct {
		name, username, password string
	}{
		{name: "wrong password", username: "alice", password: "wrong password"},
		{name: "unknown user", username: "nobody", password: "wrong password"},
		{name: "disabled user", username: "disabled", password: "correct password"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page := httptest.NewRecorder()
			h.Authorize(page, httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil))
			if page.Code != http.StatusOK {
				t.Fatalf("authorize status=%d", page.Code)
			}
			init := page.Result().Cookies()[0]
			interaction := interactionToken(t, page.Body.String())

			failure := httptest.NewRecorder()
			h.Login(failure, postLogin(init, interaction, tc.username, tc.password))
			if failure.Code != http.StatusUnauthorized || failure.Body.String() != "Invalid user credentials\n" || failure.Header().Get("Set-Cookie") != "" {
				t.Fatalf("failure status=%d body=%q set-cookie=%q", failure.Code, failure.Body.String(), failure.Header().Get("Set-Cookie"))
			}

			completed := httptest.NewRecorder()
			h.Login(completed, postLogin(init, interaction, "alice", "correct password"))
			if completed.Code != http.StatusSeeOther || completed.Header().Get("Location") == "" {
				t.Fatalf("failure consumed interaction: status=%d location=%q", completed.Code, completed.Header().Get("Location"))
			}
		})
	}
}

func TestExpiredPasswordRecoveryIsExactOnceAndDoesNotConsumeInteraction(t *testing.T) {
	t.Parallel()
	var calls []string
	h := testHandler(t)
	h.onPasswordExpired = func(_ context.Context, subject string) error {
		calls = append(calls, subject)
		return nil
	}
	page := httptest.NewRecorder()
	h.Authorize(page, httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil))
	init, interaction := page.Result().Cookies()[0], interactionToken(t, page.Body.String())
	expired := httptest.NewRecorder()
	h.Login(expired, postLogin(init, interaction, "expired", "correct password"))
	if expired.Code != http.StatusForbidden || expired.Body.String() != "Password reset required\n" || len(calls) != 1 || calls[0] != "user-expired" {
		t.Fatalf("expired status=%d body=%q calls=%v", expired.Code, expired.Body.String(), calls)
	}
	completed := httptest.NewRecorder()
	h.Login(completed, postLogin(init, interaction, "alice", "correct password"))
	if completed.Code != http.StatusSeeOther {
		t.Fatalf("interaction consumed after recovery: status=%d body=%q", completed.Code, completed.Body.String())
	}
}

func TestExpiredPasswordRecoveryUnavailableIs503(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		callback func(context.Context, string) error
	}{
		{name: "nil"},
		{name: "error", callback: func(context.Context, string) error { return errors.New("reset unavailable") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := testHandler(t)
			h.onPasswordExpired = tc.callback
			page := httptest.NewRecorder()
			h.Authorize(page, httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil))
			init, interaction := page.Result().Cookies()[0], interactionToken(t, page.Body.String())
			response := httptest.NewRecorder()
			h.Login(response, postLogin(init, interaction, "expired", "correct password"))
			if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), "expired") || strings.Contains(response.Body.String(), "user-expired") {
				t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
			}
		})
	}
}

func TestExpiredRecoveryDoesNotRunForWrongPassword(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	calls := 0
	h.onPasswordExpired = func(context.Context, string) error { calls++; return nil }
	page := httptest.NewRecorder()
	h.Authorize(page, httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil))
	response := httptest.NewRecorder()
	h.Login(response, postLogin(page.Result().Cookies()[0], interactionToken(t, page.Body.String()), "alice", "wrong password"))
	if response.Code != http.StatusUnauthorized || calls != 0 {
		t.Fatalf("status=%d body=%q callback_calls=%d", response.Code, response.Body.String(), calls)
	}
}

func TestLoginPolicyBlocksWithoutConsumingInteraction(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	h.SetThemeURLResolver(func(_ context.Context, clientID string) (string, error) {
		if clientID != "browser-client" {
			t.Fatalf("theme client=%q", clientID)
		}
		return "/auth/v1/theme/browser-client.css?v=3", nil
	})
	h.SetLoginBrandingResolver(func(_ context.Context, clientID string) (LoginBranding, error) {
		if clientID != "browser-client" {
			t.Fatalf("branding client=%q", clientID)
		}
		return LoginBranding{LogoURL: "/auth/v1/clients/browser-client/logo?v=3"}, nil
	})
	ip := "198.51.100.40"
	now := time.Date(2030, time.January, 2, 3, 4, 5, 0, time.UTC)
	h.now = func() time.Time { return now }
	for range 7 {
		if _, err := h.policy.Failure(context.Background(), ip, now); err != nil {
			t.Fatal(err)
		}
	}
	page := httptest.NewRecorder()
	authorizeReq := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil)
	authorizeReq.RemoteAddr = ip + ":1234"
	h.Authorize(page, authorizeReq)
	if page.Code != http.StatusOK {
		t.Fatalf("authorize status=%d", page.Code)
	}
	init := page.Result().Cookies()[0]
	interaction := interactionToken(t, page.Body.String())
	blocked := postLogin(init, interaction, "alice", "correct password")
	blocked.RemoteAddr = ip + ":1234"
	response := httptest.NewRecorder()
	h.Login(response, blocked)
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" || response.Header().Get("Content-Type") == "text/html; charset=utf-8" || response.Body.String() != "Too Many Requests\n" || strings.Contains(response.Body.String(), "alice") {
		t.Fatalf("blocked status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
	htmlBlocked := postLogin(init, interaction, "alice", "correct password")
	htmlBlocked.RemoteAddr = ip + ":1234"
	htmlBlocked.Header.Set("Accept", "text/html")
	htmlBlocked.Header.Set("Accept-Language", "ko")
	htmlResponse := httptest.NewRecorder()
	branding.BrowserPageErrors(h.issuer, http.HandlerFunc(h.Login)).ServeHTTP(htmlResponse, htmlBlocked)
	if htmlResponse.Code != http.StatusTooManyRequests || htmlResponse.Header().Get("Retry-After") != response.Header().Get("Retry-After") || !strings.HasPrefix(htmlResponse.Header().Get("Content-Type"), "text/html") || htmlResponse.Header().Get("Location") != "" || len(htmlResponse.Result().Cookies()) != 0 {
		t.Fatalf("HTML block status=%d headers=%v cookies=%#v", htmlResponse.Code, htmlResponse.Header(), htmlResponse.Result().Cookies())
	}
	for _, want := range []string{
		"시도 횟수가 많습니다.", "잠시 후 다시 시도하세요.", `value="` + interaction + `"`,
		`href="/auth/v1/theme/browser-client.css?v=3"`, `src="/auth/v1/clients/browser-client/logo?v=3"`,
	} {
		if !strings.Contains(htmlResponse.Body.String(), want) {
			t.Fatalf("HTML block missing %q: %s", want, htmlResponse.Body.String())
		}
	}
	// Clearing the test-only block demonstrates the rejected request did not
	// consume the authorization interaction.
	now = now.Add(time.Minute + time.Millisecond)
	completed := postLogin(init, interaction, "alice", "correct password")
	completed.RemoteAddr = ip + ":1234"
	accepted := httptest.NewRecorder()
	h.Login(accepted, completed)
	if accepted.Code != http.StatusSeeOther {
		t.Fatalf("unblocked interaction status=%d body=%q", accepted.Code, accepted.Body.String())
	}
}

func TestUnexpectedAuthenticationErrorDoesNotResetLoginPolicy(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	ip := "198.51.100.41"
	now := time.Date(2030, time.January, 2, 3, 4, 5, 0, time.UTC)
	h.now = func() time.Time { return now }
	for range 3 {
		if _, err := h.policy.Failure(context.Background(), ip, now); err != nil {
			t.Fatal(err)
		}
	}
	before, err := h.policy.Check(context.Background(), ip, now)
	if err != nil {
		t.Fatal(err)
	}
	workLimit := errors.New("argon work limit")
	if err := h.recordSuccessfulAuthentication(context.Background(), ip, time.Hour, workLimit); !errors.Is(err, workLimit) {
		t.Fatalf("error=%v", err)
	}
	after, err := h.policy.Check(context.Background(), ip, now)
	if err != nil || after.Failures != before.Failures || after.Mean != before.Mean {
		t.Fatalf("before=%+v after=%+v err=%v", before, after, err)
	}
	if err := h.recordSuccessfulAuthentication(context.Background(), ip, time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	clamped, err := h.policy.Check(context.Background(), ip, now)
	if err != nil || clamped.Failures != 3 || clamped.Mean != 30*time.Second {
		t.Fatalf("clamped=%+v err=%v", clamped, err)
	}
}

func TestLoginFailureExtendsWriteDeadlineForEveryDelayTier(t *testing.T) {
	t.Parallel()
	seed := time.Date(2026, time.August, 31, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		failures int
		advance  time.Duration
	}{
		{failures: 6},
		{failures: 9, advance: time.Minute + time.Millisecond},
		{failures: 14, advance: 10*time.Minute + time.Millisecond},
		{failures: 19, advance: 15*time.Minute + time.Millisecond},
		{failures: 24, advance: time.Hour + time.Millisecond},
	} {
		t.Run(strconv.Itoa(tc.failures), func(t *testing.T) {
			h := testHandler(t)
			ip := "198.51.100.42"
			if err := h.policy.Success(context.Background(), ip, 30*time.Second); err != nil {
				t.Fatal(err)
			}
			for range tc.failures - 1 {
				if _, err := h.policy.Failure(context.Background(), ip, seed); err != nil {
					t.Fatal(err)
				}
			}
			now := seed.Add(tc.advance)
			var waited time.Duration
			h.wait = func(_ context.Context, delay time.Duration) error { waited = delay; return nil }
			var deadline time.Time
			h.deadline = func(_ http.ResponseWriter, value time.Time) error { deadline = value; return nil }

			page := httptest.NewRecorder()
			authorizeReq := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil)
			authorizeReq.RemoteAddr = ip + ":1234"
			h.Authorize(page, authorizeReq)
			request := postLogin(page.Result().Cookies()[0], interactionToken(t, page.Body.String()), "alice", "wrong password")
			h.now = func() time.Time { return now }
			request.RemoteAddr = ip + ":1234"
			response := httptest.NewRecorder()
			h.Login(response, request)

			wantDelay := loginpolicy.Delay(loginpolicy.Status{Failures: int64(tc.failures), Mean: 30 * time.Second}, 0)
			if response.Code != http.StatusUnauthorized || waited != wantDelay || !deadline.Equal(now.Add(wantDelay+failureWriteGrace)) {
				t.Fatalf("status=%d waited=%s deadline=%s want-delay=%s", response.Code, waited, deadline, wantDelay)
			}
		})
	}
}

func TestCancelledLoginKeepsAccountFailureAccounting(t *testing.T) {
	t.Parallel()
	t.Run("delay", func(t *testing.T) {
		h, db := testHandlerWithDB(t, false)
		request := postLoginViaAuthorize(t, h, "alice", "wrong password")
		requestCtx, cancel := context.WithCancel(request.Context())
		defer cancel()
		request = request.WithContext(requestCtx)
		// Simulate the caller disconnecting while the punitive delay runs.
		h.wait = func(ctx context.Context, _ time.Duration) error {
			cancel()
			return ctx.Err()
		}

		response := httptest.NewRecorder()
		h.Login(response, request)
		if response.Body.Len() != 0 {
			t.Fatalf("cancelled login wrote a response: status=%d body=%q", response.Code, response.Body.String())
		}
		if count := accountFailureCount(t, db, loginpolicy.AccountStuffingDigest("alice")); count != 1 {
			t.Fatalf("account failures after cancellation=%d want=1", count)
		}
	})

	t.Run("newly blocked ip", func(t *testing.T) {
		h, db := testHandlerWithDB(t, false)
		now := time.Date(2030, time.January, 2, 3, 4, 5, 0, time.UTC)
		h.now = func() time.Time { return now }
		// Six prior failures leave the block transition to this request.
		for range 6 {
			if _, err := h.policy.Failure(context.Background(), "192.0.2.1", now); err != nil {
				t.Fatal(err)
			}
		}

		response := httptest.NewRecorder()
		h.Login(response, postLoginViaAuthorize(t, h, "alice", "wrong password"))
		if response.Code != http.StatusTooManyRequests {
			t.Fatalf("blocked login status=%d body=%q", response.Code, response.Body.String())
		}
		if count := accountFailureCount(t, db, loginpolicy.AccountStuffingDigest("alice")); count != 1 {
			t.Fatalf("account failures after the ip block=%d want=1", count)
		}
	})

	t.Run("account write failure", func(t *testing.T) {
		h, db := testHandlerWithDB(t, false)
		if _, err := storage.Execute(context.Background(), db, rhiza.ExecuteRequest{
			RequestID: "login-test-drop-account-failures",
			SQL:       "DROP TABLE login_account_ip_failures",
		}); err != nil {
			t.Fatal(err)
		}

		response := httptest.NewRecorder()
		h.Login(response, postLoginViaAuthorize(t, h, "alice", "wrong password"))
		if response.Code != http.StatusServiceUnavailable {
			t.Fatalf("status=%d body=%q want %d", response.Code, response.Body.String(), http.StatusServiceUnavailable)
		}
	})
}

func accountFailureCount(t *testing.T, db *rhiza.DB, accountHash string) int64 {
	t.Helper()
	result, err := db.Query(context.Background(), rhiza.QueryRequest{
		SQL:         "SELECT COUNT(*) FROM login_account_ip_failures WHERE account_hash = ?",
		Args:        []any{accountHash},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
		t.Fatalf("unexpected count result %#v", result.Rows)
	}
	count, ok := result.Rows[0][0].(int64)
	if !ok {
		t.Fatalf("unexpected count type %#v", result.Rows[0][0])
	}
	return count
}

func TestLoginPageOmitsUnverifiableCaptchaField(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	page := httptest.NewRecorder()
	h.Authorize(page, httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil))
	body := page.Body.String()
	if page.Code != http.StatusOK {
		t.Fatalf("authorize status=%d", page.Code)
	}
	// The login POST accepts exactly interaction, username and password. A
	// rendered challenge field would make every browser submission a 400.
	if strings.Contains(body, "captcha") {
		t.Fatalf("login page renders an unverifiable captcha field: %s", body)
	}
	for _, field := range []string{"name=\"interaction\"", "name=\"username\"", "name=\"password\""} {
		if !strings.Contains(body, field) {
			t.Fatalf("login page is missing %s: %s", field, body)
		}
	}
}

func TestAuthorizePromptNoneAndRejectsCrossSiteOrAmbiguousForms(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	values := authorizeValues()
	values.Set("prompt", "none")
	response := httptest.NewRecorder()
	h.Authorize(response, httptest.NewRequest(http.MethodGet, authorizePath+"?"+values.Encode(), nil))
	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil || location.Query().Get("error") != "login_required" {
		t.Fatalf("prompt none status=%d location=%q err=%v", response.Code, response.Header().Get("Location"), err)
	}
	request := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader("interaction=a&interaction=b&username=alice&password=x"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	response = httptest.NewRecorder()
	h.Login(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("ambiguous form status=%d", response.Code)
	}
	request = httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader("interaction=a&username=alice&password=x"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	response = httptest.NewRecorder()
	h.Login(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("cross-site status=%d", response.Code)
	}
}

func TestParseLoginFormPasswordBoundary(t *testing.T) {
	t.Parallel()
	valid := strings.Repeat("🙂", 256)
	for _, tc := range []struct {
		name string
		body string
		want bool
	}{
		{name: "256 unicode code points", body: url.Values{"interaction": {"a"}, "username": {"alice"}, "password": {valid}}.Encode(), want: true},
		{name: "257 unicode code points", body: url.Values{"interaction": {"a"}, "username": {"alice"}, "password": {strings.Repeat("🙂", 257)}}.Encode()},
		{name: "invalid utf8", body: "interaction=a&username=alice&password=%FF"},
		{name: "empty", body: "interaction=a&username=alice&password="},
		{name: "duplicate password", body: "interaction=a&username=alice&password=x&password=y"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(tc.body))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			form, err := parseLoginForm(httptest.NewRecorder(), request)
			if (err == nil) != tc.want {
				t.Fatalf("parse err=%v form=%+v", err, form)
			}
		})
	}
}

func TestAuthorizeAuthenticatedSessionPromptAndMaxAgePolicy(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	cookie := authenticatedCookie(t, h)
	for _, tc := range []struct {
		name         string
		prompt       string
		maxAge       string
		wantLogin    bool
		wantRequired bool
	}{
		{name: "reuses authenticated session"},
		{name: "prompt login", prompt: "login", wantLogin: true},
		{name: "select account", prompt: "select_account", wantLogin: true},
		{name: "prompt consent", prompt: "consent", wantLogin: true},
		{name: "max age zero", maxAge: "0", wantLogin: true},
		{name: "prompt none authenticated", prompt: "none"},
		{name: "prompt none expired max age", prompt: "none", maxAge: "0", wantRequired: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			values := authorizeValues()
			if tc.prompt != "" {
				values.Set("prompt", tc.prompt)
			}
			if tc.maxAge != "" {
				values.Set("max_age", tc.maxAge)
			}
			request := httptest.NewRequest(http.MethodGet, authorizePath+"?"+values.Encode(), nil)
			request.AddCookie(cookie)
			response := httptest.NewRecorder()
			h.Authorize(response, request)
			if tc.wantLogin {
				if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/html; charset=utf-8" || interactionPattern.FindStringSubmatch(response.Body.String()) == nil {
					t.Fatalf("forced login status=%d headers=%#v body=%q", response.Code, response.Header(), response.Body.String())
				}
				start := httptest.NewRequest(http.MethodGet, "/upstream/start?prompt=login", nil)
				for _, c := range response.Result().Cookies() {
					start.AddCookie(c)
				}
				prompt, err := h.ExternalAuthenticationPrompt(start, interactionToken(t, response.Body.String()))
				want := ""
				if tc.prompt == "login" || tc.prompt == "select_account" {
					want = "select_account"
				}
				if err != nil || prompt != want {
					t.Fatalf("provider prompt=%q want=%q err=%v", prompt, want, err)
				}
				return
			}
			location, err := url.Parse(response.Header().Get("Location"))
			if err != nil || response.Code != http.StatusSeeOther {
				t.Fatalf("authorize status=%d location=%q err=%v", response.Code, response.Header().Get("Location"), err)
			}
			if tc.wantRequired {
				if location.Query().Get("error") != "login_required" {
					t.Fatalf("login required location=%q", location)
				}
				return
			}
			if location.Query().Get("code") == "" || location.Query().Get("error") != "" {
				t.Fatalf("authorization did not reuse session: %q", location)
			}
		})
	}
}

func TestAuthorizeLegacySessionDoesNotIssueFedCMSessionCookie(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	h.issuer = "https://issuer.example.test"
	if err := h.EnableFedCM(true); err != nil {
		t.Fatal(err)
	}
	cookie := authenticatedCookie(t, h)
	request := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.Authorize(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("status=%d location=%q body=%q", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	for _, issued := range response.Result().Cookies() {
		if issued.Name == browser.FedCMSessionCookieName {
			t.Fatalf("legacy session received FedCM cookie: %#v", issued)
		}
	}
}

func TestForceMFARejectsPasswordSessionAndPromptNoneButAllowsMFASession(t *testing.T) {
	t.Parallel()
	h, db := testHandlerWithDB(t, true)
	for _, tc := range []struct {
		name, subject, method, prompt string
		wantCode                      bool
		wantRequired                  bool
	}{
		{name: "password session", subject: "user-1", method: "pwd"},
		{name: "password session prompt none", subject: "user-1", method: "pwd", prompt: "none", wantRequired: true},
		{name: "MFA session", subject: "user-1", method: "mfa", wantCode: true},
		{name: "disabled MFA session", subject: "user-disabled", method: "mfa"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "disabled MFA session" {
				if _, err := storage.Execute(context.Background(), db, rhiza.ExecuteRequest{RequestID: "enable-before-force-mfa-session", SQL: `UPDATE identity_users SET disabled=0 WHERE subject=?`, Args: []any{tc.subject}}); err != nil {
					t.Fatal(err)
				}
			}
			session, err := h.browser.CreateSession(context.Background(), tc.subject, tc.method, time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC), "")
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "disabled MFA session" {
				if _, err := storage.Execute(context.Background(), db, rhiza.ExecuteRequest{RequestID: "disable-force-mfa-user", SQL: `UPDATE identity_users SET disabled = 1 WHERE subject = ?`, Args: []any{"user-disabled"}}); err != nil {
					t.Fatal(err)
				}
			}
			cookie, err := browser.SessionCookie(h.issuer, session.Token, session.ExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			values := authorizeValues()
			if tc.prompt != "" {
				values.Set("prompt", tc.prompt)
			}
			request := httptest.NewRequest(http.MethodGet, authorizePath+"?"+values.Encode(), nil)
			request.AddCookie(cookie)
			response := httptest.NewRecorder()
			h.Authorize(response, request)
			location, err := url.Parse(response.Header().Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantRequired {
				if response.Code != http.StatusSeeOther || location.Query().Get("error") != "login_required" {
					t.Fatalf("status=%d location=%q", response.Code, response.Header().Get("Location"))
				}
				return
			}
			if tc.wantCode {
				if response.Code != http.StatusSeeOther || location.Query().Get("code") == "" {
					t.Fatalf("status=%d location=%q", response.Code, response.Header().Get("Location"))
				}
				return
			}
			if response.Code != http.StatusOK || interactionPattern.FindStringSubmatch(response.Body.String()) == nil || location.Query().Get("code") != "" {
				t.Fatalf("status=%d location=%q body=%q", response.Code, response.Header().Get("Location"), response.Body.String())
			}
		})
	}
}

func TestForceMFANoCredentialDoesNotConsumeInteraction(t *testing.T) {
	t.Parallel()
	h := testHandlerWithForceMFA(t)
	page := httptest.NewRecorder()
	h.Authorize(page, httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil))
	if page.Code != http.StatusOK {
		t.Fatalf("authorize status=%d", page.Code)
	}
	init, interaction := page.Result().Cookies()[0], interactionToken(t, page.Body.String())
	for attempt := range 2 {
		response := httptest.NewRecorder()
		h.Login(response, postLogin(init, interaction, "alice", "correct password"))
		if response.Code != http.StatusNotAcceptable || response.Header().Get("Set-Cookie") != "" || response.Header().Get("Location") != "" {
			t.Fatalf("attempt=%d status=%d headers=%v body=%q", attempt, response.Code, response.Header(), response.Body.String())
		}
	}
}

// TestCompleteAuthenticationWithInteractionRejectsForceMFA proves the shared
// completion rejects a password-only completion against a force-MFA target and
// leaves the one-time interaction unconsumed.
func TestCompleteAuthenticationWithInteractionRejectsForceMFA(t *testing.T) {
	t.Parallel()
	h, db := testHandlerWithDB(t, true)
	page := httptest.NewRecorder()
	h.Authorize(page, httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil))
	if page.Code != http.StatusOK {
		t.Fatalf("authorize status=%d", page.Code)
	}
	init := page.Result().Cookies()[0]
	interaction := interactionToken(t, page.Body.String())
	loaded, err := h.browser.LoadAuthorizationInteractionReadOnly(context.Background(), init.Value, interaction)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	h.completeAuthenticationWithInteraction(response, request, init.Value, interaction, loaded, "user-1", "pwd", 0, 0, func() error { return nil })
	if response.Code != http.StatusForbidden {
		t.Fatalf("status=%d want=403", response.Code)
	}
	if response.Header().Get("Set-Cookie") != "" || response.Header().Get("Location") != "" {
		t.Fatalf("force-MFA rejection emitted headers=%v", response.Header())
	}
	row, err := db.Query(context.Background(), rhiza.QueryRequest{SQL: `SELECT consumed_attempt FROM browser_authorization_interactions WHERE request_id=?`, Args: []any{loaded.RequestID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(row.Rows) != 1 || row.Rows[0][0] != nil {
		t.Fatalf("interaction consumed row=%v err=%v", row.Rows, err)
	}
}

func TestPasswordCompletionRejectsStaleAuthenticationGenerations(t *testing.T) {
	t.Parallel()
	h, db := testHandlerWithDB(t, false)
	auth, err := h.identity.Authenticate(context.Background(), "alice", []byte("correct password"))
	if err != nil {
		t.Fatal(err)
	}
	page := httptest.NewRecorder()
	h.Authorize(page, httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil))
	if page.Code != http.StatusOK {
		t.Fatalf("authorize status=%d", page.Code)
	}
	init := page.Result().Cookies()[0]
	interaction := interactionToken(t, page.Body.String())
	loaded, err := h.browser.LoadAuthorizationInteractionReadOnly(context.Background(), init.Value, interaction)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := browser.CanonicalTokenDigest(interaction)
	if err != nil {
		t.Fatal(err)
	}
	resetter := testPasswordResetStore(t, db)
	resetToken, _, err := resetter.IssuePasswordReset(context.Background(), auth.Subject, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := resetter.BeginPasswordReset(context.Background(), auth.Subject, resetToken)
	if err != nil {
		t.Fatal(err)
	}
	consume := func(ctx context.Context) (browser.AuthorizationInteraction, error) {
		return h.browser.ConsumeAuthorizationInteraction(ctx, init.Value, interaction)
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	h.finishAuthentication(response, request, init.Value, digest, auth.Subject, "pwd", auth.PasswordGeneration, auth.AuthenticationGeneration, func() error {
		_, err := resetter.ResetPassword(request.Context(), auth.Subject, resetToken, challenge.CookieToken, challenge.CSRFToken, []byte("ChangedPassword2"), "")
		return err
	}, consume, "192.0.2.1", loaded)
	if location := response.Header().Get("Location"); response.Code != http.StatusServiceUnavailable || location != "" {
		t.Fatalf("stale proof completion status=%d location-set=%t", response.Code, location != "")
	}
	for _, query := range []struct {
		name string
		sql  string
	}{
		{name: "authenticated session", sql: `SELECT COUNT(*) FROM browser_sessions WHERE subject=? AND revoked_at_unix_ms IS NULL`},
		{name: "authorization code", sql: `SELECT COUNT(*) FROM oauth_authorize_codes WHERE json_extract(request_json,'$.subject')=?`},
	} {
		row, err := db.Query(context.Background(), rhiza.QueryRequest{SQL: query.sql, Args: []any{auth.Subject}, Consistency: rhiza.ConsistencyLinearizable})
		if err != nil || len(row.Rows) != 1 || row.Rows[0][0].(int64) != 0 {
			t.Fatalf("%s count=%v err=%v", query.name, row.Rows, err)
		}
	}
}

func TestPasswordResetRevokesSessionIssuedFromCurrentProof(t *testing.T) {
	t.Parallel()
	h, db := testHandlerWithDB(t, false)
	ctx := context.Background()
	auth, err := h.identity.Authenticate(ctx, "alice", []byte("correct password"))
	if err != nil {
		t.Fatal(err)
	}
	init, err := h.browser.CreateInitSession(ctx, time.Now().Add(time.Hour), "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	session, err := h.browser.CreatePasswordSession(ctx, auth.Subject, "pwd", auth.PasswordGeneration, auth.AuthenticationGeneration, time.Now().Add(time.Hour), "192.0.2.1", init.Token)
	if err != nil {
		t.Fatalf("current proof failed to issue session: %v", err)
	}
	resetter := testPasswordResetStore(t, db)
	resetToken, _, err := resetter.IssuePasswordReset(ctx, auth.Subject, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := resetter.BeginPasswordReset(ctx, auth.Subject, resetToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resetter.ResetPassword(ctx, auth.Subject, resetToken, challenge.CookieToken, challenge.CSRFToken, []byte("ChangedPassword2"), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := h.browser.LoadSessionReadOnly(ctx, session.Token); !errors.Is(err, browser.ErrRevoked) {
		t.Fatalf("session issued before reset remains usable: %v", err)
	}
}

func testPasswordResetStore(t *testing.T, db *rhiza.DB) *identity.Store {
	t.Helper()
	hasher, err := credential.NewHasher(credential.Policy{MemoryKiB: 19 * 1024, Iterations: 2, Parallelism: 1, MaxConcurrency: 8, WaitTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	store, err := identity.NewStoreWithPasswordReset(db, hasher, credential.DefaultRules(), bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// TestCompleteAuthenticationWithInteractionRejectsForceMFACommittedAfterPassword
// models the freshness boundary: the password step resolves a non-force-MFA
// target, the client is then committed force-MFA, and the prepared completion
// must re-resolve the current policy and reject before any consume, rotation,
// or code issuance. The ForceMFA gate precedes the profile-update branch, so no
// code is issued regardless of profile state.
func TestCompleteAuthenticationWithInteractionRejectsForceMFACommittedAfterPassword(t *testing.T) {
	t.Parallel()
	h, db := testHandlerWithManagedClients(t, false)
	authority := func() (string, []any) { return "1", nil }
	profile := identity.UserValuesPolicy{RevalidateDuringLogin: true, GivenName: "required"}
	if err := h.SetUserValuesPolicy(profile); err != nil {
		t.Fatal(err)
	}
	if err := h.oauth.SetUserValuesPolicy(profile, h.identity.NeedsProfileUpdate); err != nil {
		t.Fatal(err)
	}
	client, err := clients.NewStore(db, testOIDCKeyring(t)).CreateWithGuard(context.Background(), clients.NewRequest{
		ID: "force-mfa-client", RedirectURIs: []string{"https://localhost/callback"}, Scopes: []string{"goauthy.read", "offline_access"}, DefaultScopes: []string{"goauthy.read"}, GrantTypes: []string{"authorization_code"}, Audiences: []string{"https://localhost"}, Confidential: true,
	}, authority)
	if err != nil {
		t.Fatal(err)
	}
	values := authorizeValues()
	values.Set("client_id", client.ID)
	values.Set("redirect_uri", "https://localhost/callback")
	page := httptest.NewRecorder()
	h.Authorize(page, httptest.NewRequest(http.MethodGet, authorizePath+"?"+values.Encode(), nil))
	if page.Code != http.StatusOK {
		t.Fatalf("authorize status=%d", page.Code)
	}
	init := page.Result().Cookies()[0]
	interaction := interactionToken(t, page.Body.String())
	loaded, err := h.browser.LoadAuthorizationInteractionReadOnly(context.Background(), init.Value, interaction)
	if err != nil {
		t.Fatal(err)
	}
	before, err := h.resolveAuthenticationRequest(httptest.NewRequest(http.MethodGet, authorizePath, nil), loaded.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if before.policy.ForceMFA {
		t.Fatal("expected force-MFA false before commit")
	}
	if _, err := clients.NewStore(db, testOIDCKeyring(t)).UpdateWithGuard(context.Background(), client.ID, client.Revision, clients.UpdateRequest{Confidential: true, Enabled: true, RedirectURIs: []string{"https://localhost/callback"}, Scopes: []string{"goauthy.read", "offline_access"}, DefaultScopes: []string{"goauthy.read"}, GrantTypes: []string{"authorization_code"}, Audiences: []string{"https://localhost"}, ForceMFA: true}, authority); err != nil {
		t.Fatal(err)
	}
	after, err := h.resolveAuthenticationRequest(httptest.NewRequest(http.MethodGet, authorizePath, nil), loaded.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if !after.policy.ForceMFA {
		t.Fatal("expected force-MFA true after commit")
	}
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	h.completeAuthenticationWithInteraction(response, request, init.Value, interaction, loaded, "user-1", "pwd", 0, 0, func() error { return nil })
	if response.Code != http.StatusForbidden {
		t.Fatalf("status=%d want=403", response.Code)
	}
	if response.Header().Get("Set-Cookie") != "" || response.Header().Get("Location") != "" {
		t.Fatalf("force-MFA rejection emitted headers=%v", response.Header())
	}
	row, err := db.Query(context.Background(), rhiza.QueryRequest{SQL: `SELECT consumed_attempt FROM browser_authorization_interactions WHERE request_id=?`, Args: []any{loaded.RequestID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(row.Rows) != 1 || row.Rows[0][0] != nil {
		t.Fatalf("interaction consumed row=%v err=%v", row.Rows, err)
	}
	session, err := h.browser.LoadSessionReadOnly(context.Background(), init.Value)
	if err != nil || session.Authenticated() {
		t.Fatalf("init session authenticated=%v err=%v", session.Authenticated(), err)
	}
}

func TestWebAuthnStartRejectsInvalidBrowserAndPasswordlessCookies(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	page := httptest.NewRecorder()
	h.Authorize(page, httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil))
	init := page.Result().Cookies()[0]
	interaction := interactionToken(t, page.Body.String())
	valid, err := h.passkeys.PasswordlessCookie(t.Context(), "user-1")
	if err != nil {
		t.Fatal(err)
	}
	request := func(cookie *http.Cookie) *http.Request {
		body, err := json.Marshal(passkeyStartRequest{Purpose: struct {
			Login string `json:"Login"`
		}{Login: interaction}})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/auth/v1/users/webauthn_start", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.AddCookie(init)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		return r
	}
	for _, tc := range []struct {
		name   string
		cookie *http.Cookie
		status int
	}{
		{name: "missing starts discoverable login", status: http.StatusOK},
		{name: "tampered", cookie: &http.Cookie{Name: h.passkeyCookieName(), Value: valid + "x"}, status: http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			h.WebAuthnStart(response, request(tc.cookie))
			if response.Code != tc.status || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatalf("status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
			}
		})
	}

	crossSite := request(&http.Cookie{Name: h.passkeyCookieName(), Value: valid})
	crossSite.Header.Set("Sec-Fetch-Site", "cross-site")
	crossResponse := httptest.NewRecorder()
	h.WebAuthnStart(crossResponse, crossSite)
	if crossResponse.Code != http.StatusForbidden {
		t.Fatalf("cross-site status=%d", crossResponse.Code)
	}

	if err := h.browser.RevokeSession(context.Background(), init.Value); err != nil {
		t.Fatal(err)
	}
	staleResponse := httptest.NewRecorder()
	h.WebAuthnStart(staleResponse, request(&http.Cookie{Name: h.passkeyCookieName(), Value: valid}))
	if staleResponse.Code != http.StatusForbidden {
		t.Fatalf("stale init status=%d", staleResponse.Code)
	}
}

func TestWebAuthnFinishStrictInputAndFailurePreservesInteraction(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	for _, tc := range []struct {
		name, contentType, body string
		want                    int
	}{
		{name: "wrong content type", contentType: "text/plain", body: `{}`, want: http.StatusBadRequest},
		{name: "unknown field", contentType: "application/json", body: `{"code":"x","data":"{}","extra":true}`, want: http.StatusBadRequest},
		{name: "trailing JSON", contentType: "application/json", body: `{"code":"x","data":"{}"}{}`, want: http.StatusBadRequest},
		{name: "missing data", contentType: "application/json", body: `{"code":"x"}`, want: http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/auth/v1/users/webauthn_finish", strings.NewReader(tc.body))
			request.Header.Set("Content-Type", tc.contentType)
			response := httptest.NewRecorder()
			h.WebAuthnFinish(response, request)
			if response.Code != tc.want {
				t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
			}
		})
	}

	page := httptest.NewRecorder()
	authorizeReq := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil)
	authorizeReq.RemoteAddr = "198.51.100.88:1234"
	h.Authorize(page, authorizeReq)
	init, interaction := page.Result().Cookies()[0], interactionToken(t, page.Body.String())
	failure := httptest.NewRecorder()
	finish := httptest.NewRequest(http.MethodPost, "/auth/v1/users/webauthn_finish", strings.NewReader(`{"code":"not-a-ceremony","data":"{}"}`))
	finish.Header.Set("Content-Type", "application/json")
	finish.Header.Set("Sec-Fetch-Site", "same-origin")
	finish.RemoteAddr = "198.51.100.88:1234"
	finish.AddCookie(init)
	h.WebAuthnFinish(failure, finish)
	if failure.Code != http.StatusUnauthorized || failure.Header().Get("Set-Cookie") != "" {
		t.Fatalf("failure status=%d headers=%v body=%q", failure.Code, failure.Header(), failure.Body.String())
	}
	completed := httptest.NewRecorder()
	password := postLogin(init, interaction, "alice", "correct password")
	password.RemoteAddr = "198.51.100.88:1234"
	h.Login(completed, password)
	if completed.Code != http.StatusSeeOther {
		t.Fatalf("passkey failure consumed interaction: status=%d body=%q", completed.Code, completed.Body.String())
	}
}

func TestPasswordlessCookieUsesHostPrefixOnlyForHTTPS(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	for _, tc := range []struct {
		issuer, wantName string
		secure           bool
	}{
		{issuer: "http://localhost", wantName: "goauthy-passkey"},
		{issuer: "https://issuer.example.test", wantName: "__Host-goauthy-passkey", secure: true},
	} {
		t.Run(tc.issuer, func(t *testing.T) {
			h.issuer = tc.issuer
			cookie, err := h.passwordlessCookie("opaque")
			if err != nil || cookie.Name != tc.wantName || cookie.Path != "/" || !cookie.HttpOnly || cookie.Secure != tc.secure || cookie.SameSite != http.SameSiteLaxMode {
				t.Fatalf("cookie=%#v err=%v", cookie, err)
			}
		})
	}
}

func TestConstructorStoresNormalizedIssuerForCookies(t *testing.T) {
	t.Parallel()
	base := testHandler(t)
	h, err := New("HTTPS://ISSUER.EXAMPLE.TEST/", base.browser, base.identity, base.oauth)
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := h.passwordlessCookie("opaque")
	if err != nil || h.issuer != "https://issuer.example.test" || cookie.Name != "__Host-goauthy-passkey" || !cookie.Secure {
		t.Fatalf("issuer=%q cookie=%#v err=%v", h.issuer, cookie, err)
	}
}

// Rhiza applies every migration statement through replicated consensus,
// which costs ~8s for a fresh database under -race. The migrated schema is
// built once per NodeID and each test opens a private copy.

type loginTemplateEntry struct {
	once sync.Once
	dir  string
	err  error
}

var loginTemplates = map[string]*loginTemplateEntry{
	"login-test":       {},
	"login-proxy-test": {},
}

func TestMain(m *testing.M) {
	code := m.Run()
	for _, entry := range loginTemplates {
		if entry.dir != "" {
			_ = os.RemoveAll(entry.dir)
		}
	}
	os.Exit(code)
}

func loginMigratedTemplate(t testing.TB, nodeID string) string {
	t.Helper()
	entry := loginTemplates[nodeID]
	if entry == nil {
		t.Fatalf("unknown login template node ID: %s", nodeID)
	}
	entry.once.Do(func() {
		directory, err := os.MkdirTemp("", "goauthy-login-"+nodeID+"-template-")
		if err != nil {
			entry.err = err
			return
		}
		db, err := rhiza.Open(context.Background(), rhiza.Config{NodeID: nodeID, DataDir: directory})
		if err != nil {
			_ = os.RemoveAll(directory)
			entry.err = fmt.Errorf("open %s test template: %w", nodeID, err)
			return
		}
		if err := storage.Migrate(context.Background(), db); err != nil {
			_ = db.Close()
			_ = os.RemoveAll(directory)
			entry.err = fmt.Errorf("migrate %s test template: %w", nodeID, err)
			return
		}
		if err := db.Close(); err != nil {
			_ = os.RemoveAll(directory)
			entry.err = fmt.Errorf("close %s test template: %w", nodeID, err)
			return
		}
		entry.dir = directory
	})
	if entry.err != nil {
		t.Fatal(entry.err)
	}
	return entry.dir
}

func copyDirTree(source, destination string) error {
	return filepath.WalkDir(source, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		target := filepath.Join(destination, relative)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, content, 0o644)
	})
}

// testHash hashes a password using a test hasher with high concurrency to
// avoid the ErrWorkLimit that occurs when many parallel tests hash simultaneously.
var testHasherOnce sync.Once
var testHasherInstance *credential.Hasher

func testHash(ctx context.Context, password []byte) (string, error) {
	testHasherOnce.Do(func() {
		var err error
		testHasherInstance, err = credential.NewHasher(credential.Policy{MemoryKiB: 19 * 1024, Iterations: 2, Parallelism: 1, MaxConcurrency: 8, WaitTimeout: 5 * time.Second})
		if err != nil {
			panic(err)
		}
	})
	return testHasherInstance.Hash(ctx, password)
}

func testHandler(t testing.TB) *Handler {
	return testHandlerWithForce(t, false)
}

func testHandlerWithForceMFA(t *testing.T) *Handler {
	return testHandlerWithForce(t, true)
}

func testHandlerWithForce(t testing.TB, forceMFA bool) *Handler {
	h, _ := testHandlerWithDB(t, forceMFA)
	return h
}

func testHandlerWithDB(t testing.TB, forceMFA bool) (*Handler, *rhiza.DB) {
	return testHandlerWithDBAndManaged(t, forceMFA, false)
}

// testHandlerWithManagedClients wires a managed-client store into the OAuth
// server so managed-client policy flips (for example force-MFA) are resolvable
// in tests. The managed store uses the same testOIDCKeyring as client creation.
func testHandlerWithManagedClients(t *testing.T, forceMFA bool) (*Handler, *rhiza.DB) {
	return testHandlerWithDBAndManaged(t, forceMFA, true)
}

func testHandlerWithDBAndManaged(t testing.TB, forceMFA, managed bool) (*Handler, *rhiza.DB) {
	h, db, _ := testHandlerWithDBAndManagedDirectory(t, forceMFA, managed)
	return h, db
}

func testHandlerWithDBAndManagedDirectory(t testing.TB, forceMFA, managed bool) (*Handler, *rhiza.DB, string) {
	t.Helper()
	ctx := context.Background()
	directory := t.TempDir()
	if err := copyDirTree(loginMigratedTemplate(t, "login-test"), directory); err != nil {
		t.Fatal(err)
	}
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "login-test", DataDir: directory})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	browserStore, err := browser.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	hasher, err := credential.NewHasher(credential.Policy{MemoryKiB: 19 * 1024, Iterations: 2, Parallelism: 1, MaxConcurrency: 8, WaitTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	identityStore, err := identity.NewStoreWithHasher(db, hasher)
	if err != nil {
		t.Fatal(err)
	}
	password, err := hasher.Hash(ctx, []byte("correct password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identityStore.BootstrapUser(ctx, "user-1", "alice", password); err != nil {
		t.Fatal(err)
	}
	if _, err := identityStore.BootstrapUser(ctx, "user-disabled", "disabled", password); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "login-fixture-disabled-user", SQL: `UPDATE identity_users SET disabled=1 WHERE subject='user-disabled'`}); err != nil {
		t.Fatal(err)
	}
	if _, err := identityStore.BootstrapUser(ctx, "user-expired", "expired", password); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{
		RequestID: "login-test-expire-user",
		SQL:       `UPDATE identity_users SET password_changed_at_unix_ms = ? WHERE subject = ?`,
		Args:      []any{1, "user-expired"},
	}); err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	secret[0] = 1
	var oauthServer *oauth.Server
	if managed {
		oauthServer, err = oauth.NewServerWithOIDC(ctx, db, secret, "browser-client", "0123456789abcdef", "http://localhost/callback", nil, oauth.OIDCConfig{Issuer: "http://localhost", BootstrapForceMFA: forceMFA, ManagedClients: clients.NewStore(db, testOIDCKeyring(t)), LoadSigningKey: func(context.Context) (oidc.SigningKey, error) { return oidc.SigningKey{}, nil }})
	} else if forceMFA {
		oauthServer, err = oauth.NewServerWithOIDC(ctx, db, secret, "browser-client", "0123456789abcdef", "http://localhost/callback", nil, oauth.OIDCConfig{Issuer: "http://localhost", BootstrapForceMFA: true, LoadSigningKey: func(context.Context) (oidc.SigningKey, error) { return oidc.SigningKey{}, nil }})
	} else {
		oauthServer, err = oauth.NewServer(ctx, db, secret, "browser-client", "0123456789abcdef", "http://localhost/callback")
	}
	if err != nil {
		t.Fatal(err)
	}
	passkeys, err := passkey.New(db, passkey.Config{
		RPID:          "localhost",
		RPDisplayName: "GoAuthy test",
		Origins:       []string{"http://localhost"},
		CookieKey:     secret,
		Keyring:       testOIDCKeyring(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := New("http://localhost", browserStore, identityStore, oauthServer)
	if err != nil {
		t.Fatal(err)
	}
	h.SetPolicy(loginpolicy.NewStore(db))
	h.SetPasskeyService(passkeys)
	// Existing login behavior tests exercise policy state but do not sleep.
	h.wait = func(context.Context, time.Duration) error { return nil }
	h.deadline = func(http.ResponseWriter, time.Time) error { return nil }
	return h, db, directory
}

func testOIDCKeyring(t testing.TB) *oidc.Keyring {
	t.Helper()
	dir := t.TempDir()
	key := make([]byte, 32)
	key[0] = 0x11
	if err := os.WriteFile(filepath.Join(dir, "test-1"), []byte(base64.RawURLEncoding.EncodeToString(key)), 0o600); err != nil {
		t.Fatal(err)
	}
	keyring, err := oidc.LoadKeyring(dir, "test-1")
	if err != nil {
		t.Fatal(err)
	}
	return keyring
}

func authorizeValues() url.Values {
	verifier := strings.Repeat("v", 43)
	digest := sha256.Sum256([]byte(verifier))
	return url.Values{
		"response_type": {"code"}, "client_id": {"browser-client"}, "redirect_uri": {"http://localhost/callback"},
		"scope": {"goauthy.read offline_access"}, "state": {strings.Repeat("s", 32)},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])}, "code_challenge_method": {"S256"},
	}
}

var interactionPattern = regexp.MustCompile(`name="interaction" value="([A-Za-z0-9_-]{43})"`)

var fedCMCSRFPattern = regexp.MustCompile(`name="csrf_token" value="([A-Za-z0-9_-]{43})"`)

func TestFedCMLandingUsesSharedPasswordTransitionAndOneTimeClaim(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	h.issuer = "https://issuer.example.test"
	if err := h.EnableFedCM(true); err != nil {
		t.Fatal(err)
	}
	peer := "198.51.100.42:1234"
	get := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	get.RemoteAddr = peer
	get.Header.Set("Accept-Language", "ko")
	page := httptest.NewRecorder()
	h.FedCMLanding(page, get)
	if page.Code != http.StatusOK || page.Header().Get("Cache-Control") != "no-store" || !strings.Contains(page.Body.String(), `name="fedcm"`) {
		t.Fatalf("landing status=%d headers=%#v body=%s", page.Code, page.Header(), page.Body.String())
	}
	cookies := page.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-goauthy_session" || !cookies[0].Secure {
		t.Fatalf("landing cookies=%#v", cookies)
	}
	interaction := interactionPattern.FindStringSubmatch(page.Body.String())
	csrf := fedCMCSRFPattern.FindStringSubmatch(page.Body.String())
	if len(interaction) != 2 || len(csrf) != 2 {
		t.Fatalf("landing tokens interaction=%v csrf=%v", interaction, csrf)
	}

	values := url.Values{"fedcm": {"1"}, "interaction": {interaction[1]}, "csrf_token": {csrf[1]}, "username": {"alice"}, "password": {"correct password"}}
	post := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(values.Encode()))
	post.RemoteAddr = peer
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Origin", "https://issuer.example.test")
	post.Header.Set("Sec-Fetch-Site", "same-origin")
	post.Header.Set("Accept-Language", "ko")
	post.AddCookie(cookies[0])
	completed := httptest.NewRecorder()
	h.FedCMLanding(completed, post)
	if completed.Code != http.StatusOK || completed.Header().Get("Content-Language") != "ko" || !strings.Contains(completed.Header().Get("Vary"), "Accept-Language") || !strings.Contains(completed.Body.String(), "로그인되었습니다.") || len(completed.Result().Cookies()) != 2 {
		t.Fatalf("completion status=%d cookies=%#v body=%q", completed.Code, completed.Result().Cookies(), completed.Body.String())
	}
	rotated := completed.Result().Cookies()[0]
	session, err := h.browser.LoadSession(context.Background(), rotated.Value)
	if err != nil || session.Subject != "user-1" || session.AuthenticationMethod != "pwd" || session.PeerIP != "198.51.100.42" {
		t.Fatalf("rotated session=%#v err=%v", session, err)
	}

	replay := httptest.NewRecorder()
	replayReq := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(values.Encode()))
	replayReq.RemoteAddr = peer
	replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayReq.Header.Set("Origin", "https://issuer.example.test")
	replayReq.Header.Set("Sec-Fetch-Site", "same-origin")
	replayReq.AddCookie(cookies[0])
	h.FedCMLanding(replay, replayReq)
	if replay.Code != http.StatusForbidden || replay.Header().Get("Set-Cookie") != "" {
		t.Fatalf("replay status=%d headers=%v body=%q", replay.Code, replay.Header(), replay.Body.String())
	}
}

func TestFedCMExistingSessionRendersLocalizedSuccess(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	h.issuer = "https://issuer.example.test"
	if err := h.EnableFedCM(true); err != nil {
		t.Fatal(err)
	}
	issued, err := h.browser.CreateSession(context.Background(), "user-1", "pwd", time.Now().Add(time.Hour), "203.0.113.8")
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := browser.SessionCookie(h.issuer, issued.Token, issued.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	request.RemoteAddr = "203.0.113.8:1234"
	request.Header.Set("Accept-Language", "ko")
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	h.FedCMLanding(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Language") != "ko" || !strings.Contains(response.Header().Get("Vary"), "Accept-Language") || !strings.Contains(response.Body.String(), "로그인되었습니다.") {
		t.Fatalf("status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
}

func TestFedCMLandingConcurrentPostsHaveOneWinner(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	h.issuer = "https://issuer.example.test"
	if err := h.EnableFedCM(true); err != nil {
		t.Fatal(err)
	}
	get := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	get.RemoteAddr = "198.51.100.45:1234"
	page := httptest.NewRecorder()
	h.FedCMLanding(page, get)
	init := page.Result().Cookies()[0]
	interaction := interactionPattern.FindStringSubmatch(page.Body.String())[1]
	csrf := fedCMCSRFPattern.FindStringSubmatch(page.Body.String())[1]
	values := url.Values{"fedcm": {"1"}, "interaction": {interaction}, "csrf_token": {csrf}, "username": {"alice"}, "password": {"correct password"}}
	start := make(chan struct{})
	responses := make(chan *httptest.ResponseRecorder, 2)
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(values.Encode()))
			req.RemoteAddr = get.RemoteAddr
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", "https://issuer.example.test")
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.AddCookie(init)
			response := httptest.NewRecorder()
			h.FedCMLanding(response, req)
			responses <- response
		}()
	}
	close(start)
	wait.Wait()
	close(responses)
	winners := 0
	for response := range responses {
		if response.Code == http.StatusOK {
			winners++
		} else if response.Code != http.StatusForbidden {
			t.Fatalf("concurrent status=%d body=%q", response.Code, response.Body.String())
		}
	}
	if winners != 1 {
		t.Fatalf("concurrent winners=%d", winners)
	}
}

func TestFedCMLandingRejectsCrossSiteAndCSRFWithoutConsuming(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	h.issuer = "https://issuer.example.test"
	if err := h.EnableFedCM(true); err != nil {
		t.Fatal(err)
	}
	get := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	get.RemoteAddr = "198.51.100.43:1234"
	page := httptest.NewRecorder()
	h.FedCMLanding(page, get)
	init := page.Result().Cookies()[0]
	interaction := interactionPattern.FindStringSubmatch(page.Body.String())[1]
	csrf := fedCMCSRFPattern.FindStringSubmatch(page.Body.String())[1]
	values := url.Values{"fedcm": {"1"}, "interaction": {interaction}, "csrf_token": {csrf + "x"}, "username": {"alice"}, "password": {"correct password"}}
	for _, tc := range []struct {
		name, site, origin string
	}{
		{name: "cross-site", site: "cross-site", origin: "https://issuer.example.test"},
		{name: "wrong-origin", site: "same-origin", origin: "https://attacker.example.test"},
		{name: "csrf", site: "same-origin", origin: "https://issuer.example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(values.Encode()))
			req.RemoteAddr = "198.51.100.43:1234"
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", tc.origin)
			req.Header.Set("Sec-Fetch-Site", tc.site)
			req.AddCookie(init)
			response := httptest.NewRecorder()
			h.FedCMLanding(response, req)
			if response.Code != http.StatusForbidden {
				t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
			}
			if _, err := h.browser.LoadAuthorizationInteractionReadOnly(context.Background(), init.Value, interaction); err != nil {
				t.Fatalf("interaction consumed on %s: %v", tc.name, err)
			}
		})
	}
}

func TestFedCMLandingNeverDowngradesForcedMFAToPassword(t *testing.T) {
	t.Parallel()
	h := testHandlerWithForceMFA(t)
	h.issuer = "https://issuer.example.test"
	h.SetFedCMForceMFA(true)
	if err := h.EnableFedCM(true); err != nil {
		t.Fatal(err)
	}
	get := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	get.RemoteAddr = "198.51.100.44:1234"
	page := httptest.NewRecorder()
	h.FedCMLanding(page, get)
	init := page.Result().Cookies()[0]
	interaction := interactionPattern.FindStringSubmatch(page.Body.String())[1]
	csrf := fedCMCSRFPattern.FindStringSubmatch(page.Body.String())[1]
	values := url.Values{"fedcm": {"1"}, "interaction": {interaction}, "csrf_token": {csrf}, "username": {"alice"}, "password": {"correct password"}}
	post := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(values.Encode()))
	post.RemoteAddr = get.RemoteAddr
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Origin", "https://issuer.example.test")
	post.Header.Set("Sec-Fetch-Site", "same-origin")
	post.AddCookie(init)
	response := httptest.NewRecorder()
	h.FedCMLanding(response, post)
	if response.Code != http.StatusForbidden || response.Header().Get("Set-Cookie") != "" {
		t.Fatalf("status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
	if _, err := h.browser.LoadAuthorizationInteractionReadOnly(context.Background(), init.Value, interaction); err != nil {
		t.Fatalf("forced MFA consumed interaction: %v", err)
	}
}

func interactionToken(t testing.TB, page string) string {
	t.Helper()
	match := interactionPattern.FindStringSubmatch(page)
	if len(match) != 2 {
		t.Fatalf("interaction missing from page: %s", page)
	}
	return match[1]
}

func externalAuthorization(t testing.TB, h *Handler) (*http.Cookie, string, string) {
	t.Helper()
	page := httptest.NewRecorder()
	h.Authorize(page, httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil))
	if page.Code != http.StatusOK {
		t.Fatalf("authorize status=%d body=%q", page.Code, page.Body.String())
	}
	init := page.Result().Cookies()
	if len(init) != 1 {
		t.Fatalf("init cookies=%#v", init)
	}
	interaction := interactionToken(t, page.Body.String())
	return init[0], interaction, interactionDigest(interaction)
}

func interactionDigest(token string) string {
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		panic(err)
	}
	digest := sha256.Sum256(decoded)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func otherBrowserToken() string { return strings.Repeat("A", 43) }

func postLogin(cookie *http.Cookie, interaction, username, password string) *http.Request {
	form := url.Values{"interaction": {interaction}, "username": {username}, "password": {password}}
	request := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(cookie)
	return request
}

func authenticatedCookie(t *testing.T, h *Handler) *http.Cookie {
	t.Helper()
	session, err := h.browser.CreateSession(context.Background(), "user-1", "pwd", time.Date(2100, time.January, 1, 0, 0, 0, 0, time.UTC), "")
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := browser.SessionCookie(h.issuer, session.Token, session.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	return cookie
}

func testHandlerWithTrustedProxies(t *testing.T) *Handler {
	t.Helper()
	ctx := context.Background()
	directory := t.TempDir()
	if err := copyDirTree(loginMigratedTemplate(t, "login-proxy-test"), directory); err != nil {
		t.Fatal(err)
	}
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "login-proxy-test", DataDir: directory})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	browserStore, err := browser.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	hasher, err := credential.NewHasher(credential.Policy{MemoryKiB: 19 * 1024, Iterations: 2, Parallelism: 1, MaxConcurrency: 8, WaitTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	identityStore, err := identity.NewStoreWithHasher(db, hasher)
	if err != nil {
		t.Fatal(err)
	}
	password, err := hasher.Hash(ctx, []byte("correct password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identityStore.BootstrapUser(ctx, "user-1", "alice", password); err != nil {
		t.Fatal(err)
	}
	secret := make([]byte, 32)
	secret[0] = 1
	oauthServer, err := oauth.NewServer(ctx, db, secret, "browser-client", "0123456789abcdef", "http://localhost/callback")
	if err != nil {
		t.Fatal(err)
	}
	trustedProxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	h, err := New("http://localhost", browserStore, identityStore, oauthServer)
	if err != nil {
		t.Fatal(err)
	}
	h.SetPolicy(loginpolicy.NewStore(db))
	h.SetTrustedProxies(trustedProxies)
	h.wait = func(context.Context, time.Duration) error { return nil }
	h.deadline = func(http.ResponseWriter, time.Time) error { return nil }
	return h
}

func BenchmarkLoginInteractionCost(b *testing.B) {
	h := testHandler(b)
	initCookie, interactionToken, _ := externalAuthorization(b, h)
	ctx := context.Background()
	valid, err := h.browser.LoadAuthorizationInteractionReadOnly(ctx, initCookie.Value, interactionToken)
	if err != nil {
		b.Fatal(err)
	}
	if valid.RequestID == "" || len(valid.Payload) == 0 {
		b.Fatalf("fixture interaction is incomplete: %#v", valid)
	}

	otherSession, err := h.browser.CreateInitSession(ctx, time.Now().Add(time.Hour), "")
	if err != nil {
		b.Fatal(err)
	}
	if _, err := h.browser.LoadAuthorizationInteractionReadOnly(ctx, otherSession.Token, interactionToken); !errors.Is(err, browser.ErrNotFound) {
		b.Fatalf("mismatched live init session err=%v, want %v", err, browser.ErrNotFound)
	}

	request := httptest.NewRequest(http.MethodGet, authorizePath, nil)
	resolved, err := h.resolveAuthenticationRequest(request, valid.Payload)
	if err != nil {
		b.Fatal(err)
	}
	wantClientID := authorizeValues().Get("client_id")
	if resolved.original == nil || resolved.policy.ClientID != wantClientID || resolved.policy.RedirectURI != authorizeValues().Get("redirect_uri") || resolved.original.URL.RequestURI() != string(valid.Payload) {
		b.Fatalf("resolved saved request mismatch: policy=%#v original=%v", resolved.policy, resolved.original)
	}

	b.Run("lookup-live-session", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			got, err := h.browser.LoadAuthorizationInteractionReadOnly(ctx, initCookie.Value, interactionToken)
			if err != nil || got.RequestID != valid.RequestID || !bytes.Equal(got.Payload, valid.Payload) {
				b.Fatalf("lookup result=%#v err=%v", got, err)
			}
		}
		b.StopTimer()
		got, err := h.browser.LoadAuthorizationInteractionReadOnly(ctx, initCookie.Value, interactionToken)
		if err != nil || got.RequestID != valid.RequestID || !bytes.Equal(got.Payload, valid.Payload) {
			b.Fatalf("interaction changed or was consumed: result=%#v err=%v", got, err)
		}
	})

	b.Run("lookup-mismatched-live-session", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := h.browser.LoadAuthorizationInteractionReadOnly(ctx, otherSession.Token, interactionToken); !errors.Is(err, browser.ErrNotFound) {
				b.Fatalf("mismatched-session lookup err=%v, want %v", err, browser.ErrNotFound)
			}
		}
		b.StopTimer()
		if _, err := h.browser.LoadAuthorizationInteractionReadOnly(ctx, initCookie.Value, interactionToken); err != nil {
			b.Fatalf("mismatched lookup affected the bound interaction: %v", err)
		}
	})

	b.Run("saved-request-resolver", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			got, err := h.resolveAuthenticationRequest(request, valid.Payload)
			if err != nil || got.original == nil || got.policy.ClientID != wantClientID || got.policy.RedirectURI != resolved.policy.RedirectURI || got.original.URL.RequestURI() != string(valid.Payload) {
				b.Fatalf("resolver result=%#v err=%v", got, err)
			}
		}
		b.StopTimer()
		got, err := h.browser.LoadAuthorizationInteractionReadOnly(ctx, initCookie.Value, interactionToken)
		if err != nil || got.RequestID != valid.RequestID || !bytes.Equal(got.Payload, valid.Payload) {
			b.Fatalf("resolver changed or consumed interaction: result=%#v err=%v", got, err)
		}
	})
}

func TestAuthorizeRejectsMalformedForwardedHeaderFromTrustedProxy(t *testing.T) {
	t.Parallel()
	h := testHandlerWithTrustedProxies(t)
	get := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil)
	get.RemoteAddr = "10.0.0.1:443"
	get.Header.Set("Forwarded", "for=unknown")
	page := httptest.NewRecorder()
	h.Authorize(page, get)
	if page.Code != http.StatusBadRequest {
		t.Fatalf("status=%d want %d", page.Code, http.StatusBadRequest)
	}
}

func TestAuthorizeRejectsAmbiguousForwardedHeaderFromTrustedProxy(t *testing.T) {
	t.Parallel()
	h := testHandlerWithTrustedProxies(t)
	get := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil)
	get.RemoteAddr = "10.0.0.1:443"
	get.Header.Set("Forwarded", "for=203.0.113.8, for=198.51.100.9")
	page := httptest.NewRecorder()
	h.Authorize(page, get)
	if page.Code != http.StatusBadRequest {
		t.Fatalf("status=%d want %d", page.Code, http.StatusBadRequest)
	}
}

func TestAuthorizeAcceptsValidForwardedFromTrustedProxy(t *testing.T) {
	t.Parallel()
	h := testHandlerWithTrustedProxies(t)
	get := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil)
	get.RemoteAddr = "10.0.0.1:443"
	get.Header.Set("Forwarded", "for=203.0.113.8;proto=https")
	page := httptest.NewRecorder()
	h.Authorize(page, get)
	if page.Code != http.StatusOK {
		t.Fatalf("status=%d want %d", page.Code, http.StatusOK)
	}
}

func TestAuthorizeIgnoresForwardedFromUntrustedPeer(t *testing.T) {
	t.Parallel()
	h := testHandlerWithTrustedProxies(t)
	get := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil)
	get.RemoteAddr = "198.51.100.1:443"
	get.Header.Set("Forwarded", "for=203.0.113.8")
	page := httptest.NewRecorder()
	h.Authorize(page, get)
	if page.Code != http.StatusOK {
		t.Fatalf("status=%d want %d", page.Code, http.StatusOK)
	}
}

func TestSessionIPBindingRejectsMismatchedPeer(t *testing.T) {
	t.Parallel()
	h := testHandlerWithTrustedProxies(t)
	ctx := context.Background()
	now := time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return now }

	// Create session bound to 203.0.113.8
	issued, err := h.browser.CreateSession(ctx, "user-1", "pwd", now.Add(time.Hour), "203.0.113.8")
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := browser.SessionCookie(h.issuer, issued.Token, issued.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}

	// Request from a different IP — should fail
	get := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil)
	get.RemoteAddr = "10.0.0.1:443"
	get.Header.Set("Forwarded", "for=198.51.100.9")
	get.AddCookie(cookie)
	page := httptest.NewRecorder()
	h.Authorize(page, get)
	if page.Code != http.StatusOK {
		t.Fatalf("status=%d want %d (mismatched IP should be treated as no session)", page.Code, http.StatusOK)
	}
	// Verify it created a new init session rather than using the mismatched one
	newCookies := page.Result().Cookies()
	if len(newCookies) == 0 {
		t.Fatal("expected new session cookie")
	}
}

func TestSessionIPBindingAcceptsMatchingPeer(t *testing.T) {
	t.Parallel()
	h := testHandlerWithTrustedProxies(t)
	ctx := context.Background()
	now := time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return now }

	// Create unauthenticated session bound to 203.0.113.8
	issued, err := h.browser.CreateInitSession(ctx, now.Add(time.Minute), "203.0.113.8")
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := browser.SessionCookie(h.issuer, issued.Token, issued.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}

	// Request from matching IP via trusted proxy — should reuse session
	get := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil)
	get.RemoteAddr = "10.0.0.1:443"
	get.Header.Set("Forwarded", "for=203.0.113.8")
	get.AddCookie(cookie)
	page := httptest.NewRecorder()
	h.Authorize(page, get)
	if page.Code != http.StatusOK {
		t.Fatalf("status=%d want %d", page.Code, http.StatusOK)
	}
	// When session is reused, the cookie is re-set with the same token.
	for _, c := range page.Result().Cookies() {
		if c.Name == "goauthy_session" && c.Value != issued.Token {
			t.Fatalf("new session cookie (value=%s) differs from original (value=%s)", c.Value, issued.Token)
		}
	}
}

func TestSessionIPBindingDirectModeRejectsMismatchedPeer(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	ctx := context.Background()
	now := time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return now }

	// Create session bound to 203.0.113.8 (no trusted proxies — direct mode).
	issued, err := h.browser.CreateSession(ctx, "user-1", "pwd", now.Add(time.Hour), "203.0.113.8")
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := browser.SessionCookie(h.issuer, issued.Token, issued.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}

	// Request from a different raw TCP peer — should reject the bound session.
	get := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil)
	get.RemoteAddr = "198.51.100.9:12345"
	get.AddCookie(cookie)
	page := httptest.NewRecorder()
	h.Authorize(page, get)
	if page.Code != http.StatusOK {
		t.Fatalf("status=%d want %d (direct-mode mismatch should fall through to new init session)", page.Code, http.StatusOK)
	}
	newCookies := page.Result().Cookies()
	if len(newCookies) == 0 {
		t.Fatal("expected new session cookie")
	}
	for _, c := range newCookies {
		if c.Name == "goauthy_session" && c.Value == issued.Token {
			t.Fatalf("mismatched direct-mode peer should not reuse bound session (value=%s)", c.Value)
		}
	}
}

// An unauthenticated init-session cookie must be reused rather than replaced.
// The second authorize renders its own one-time interaction against the same
// session, and no extra session is created.
func TestAuthorizeReusesUnauthenticatedSessionCookieAcrossRequests(t *testing.T) {
	t.Parallel()
	h, db := testHandlerWithDB(t, false)
	ctx := context.Background()
	first := httptest.NewRecorder()
	h.Authorize(first, httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil))
	if first.Code != http.StatusOK {
		t.Fatalf("first authorize status=%d body=%q", first.Code, first.Body.String())
	}
	cookie := first.Result().Cookies()[0]
	firstInteraction := interactionToken(t, first.Body.String())

	reuse := httptest.NewRequest(http.MethodGet, authorizePath+"?"+authorizeValues().Encode(), nil)
	reuse.AddCookie(cookie)
	second := httptest.NewRecorder()
	h.Authorize(second, reuse)
	if second.Code != http.StatusOK {
		t.Fatalf("reuse authorize status=%d body=%q", second.Code, second.Body.String())
	}
	reusedCookie := second.Result().Cookies()[0]
	secondInteraction := interactionToken(t, second.Body.String())
	if reusedCookie.Name != cookie.Name || reusedCookie.Value != cookie.Value {
		t.Fatalf("session cookie changed across authorize requests: %v then %v", cookie, reusedCookie)
	}
	if firstInteraction == secondInteraction {
		t.Fatal("each authorize request must render its own one-time interaction")
	}
	session, err := h.browser.LoadSessionReadOnly(ctx, cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	if session.Subject != "" || session.AuthenticationMethod != "" || session.Authenticated() {
		t.Fatalf("reused cookie must stay unauthenticated: %+v", session)
	}
	firstLoaded, err := h.browser.LoadAuthorizationInteractionReadOnly(ctx, cookie.Value, firstInteraction)
	if err != nil {
		t.Fatalf("first interaction must stay bound to the reused session: %v", err)
	}
	secondLoaded, err := h.browser.LoadAuthorizationInteractionReadOnly(ctx, cookie.Value, secondInteraction)
	if err != nil {
		t.Fatalf("second interaction must be bound to the reused session: %v", err)
	}
	if firstLoaded.RequestID == secondLoaded.RequestID {
		t.Fatalf("distinct authorize requests must carry distinct request IDs: %q", firstLoaded.RequestID)
	}
	// The reuse branch must not create a second session.
	result, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT COUNT(*) FROM browser_sessions`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
		t.Fatalf("session count read: %+v %v", result.Rows, err)
	}
	if count := result.Rows[0][0].(int64); count != 1 {
		t.Fatalf("browser_sessions=%d want 1", count)
	}
	// Both interactions stay independently usable against that one session.
	if _, err := h.browser.ConsumeAuthorizationInteraction(ctx, cookie.Value, firstInteraction); err != nil {
		t.Fatalf("first interaction must still be consumable: %v", err)
	}
	if _, err := h.browser.LoadAuthorizationInteractionReadOnly(ctx, cookie.Value, secondInteraction); err != nil {
		t.Fatalf("consuming the first interaction must not disturb the second: %v", err)
	}
}

func TestFedCMLandingExtendsReusedInitSession(t *testing.T) {
	h := testHandler(t)
	h.issuer = "https://issuer.example.test"
	if err := h.EnableFedCM(true); err != nil {
		t.Fatal(err)
	}
	const peer = "198.51.100.42"
	now := time.Now().UTC().Truncate(time.Second)
	h.now = func() time.Time { return now }
	init, err := h.browser.CreateInitSession(t.Context(), now.Add(time.Minute), peer)
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := browser.SessionCookie(h.issuer, init.Token, init.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.RemoteAddr = peer + ":1234"
	req.AddCookie(cookie)
	page := httptest.NewRecorder()
	h.FedCMLanding(page, req)
	cookies := page.Result().Cookies()
	want := now.Add(15 * time.Minute)
	if page.Code != 200 || len(cookies) != 1 || cookies[0].Value != init.Token || !cookies[0].Expires.Equal(want) {
		t.Fatalf("init cookie was not renewed, status=%d", page.Code)
	}
	stored, err := h.browser.LoadSessionReadOnlyForPeer(t.Context(), init.Token, peer)
	if err != nil || !stored.ExpiresAt.Equal(want) {
		t.Fatalf("stored expiry=%v want %v err=%v", stored.ExpiresAt, want, err)
	}
}
