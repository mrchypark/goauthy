package login

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"github.com/ncruces/go-sqlite3/driver"
)

func TestAccountLoginFreshGETSingleMutation(t *testing.T) {
	h, db, directory := testHandlerWithDBAndManagedDirectory(t, false, false)
	before := committedLoginMutations(t, db, directory)
	started := time.Now()
	cookie, interactionToken, csrf := accountLoginPage(t, h)
	after := committedLoginMutations(t, db, directory)
	if got := after - before; got != 1 {
		t.Fatalf("fresh account GET committed mutations=%d want=1", got)
	}
	session, err := h.browser.LoadSessionReadOnlyForPeer(t.Context(), cookie.Value, "203.0.113.8")
	if err != nil || session.Authenticated() {
		t.Fatalf("init session invalid: %v", err)
	}
	interaction, err := h.browser.LoadAuthorizationInteractionReadOnly(t.Context(), cookie.Value, interactionToken)
	if err != nil {
		t.Fatal(err)
	}
	if browser.ValidateCSRFToken(cookie.Value, csrf) != nil || !interaction.ExpiresAt.Equal(session.ExpiresAt) || session.ExpiresAt.Before(started.Add(interactionLifetime-time.Second)) || session.ExpiresAt.After(time.Now().Add(interactionLifetime)) {
		t.Fatal("CSRF binding or session/interaction TTL changed")
	}
	if _, err := h.browser.LoadSessionReadOnlyForPeer(t.Context(), cookie.Value, "203.0.113.9"); err == nil {
		t.Fatal("wrong peer accepted")
	}
	t.Logf("fresh account GET committed mutations=%d; peer/CSRF/TTL verified", after-before)
}

// AppliedSlot also includes consensus controls (for example leader schedules),
// so its delta is not an SQL mutation count. Inspect the pinned SDK's receipt
// ledger only in this isolated synthetic fixture, well within its retention window.
func committedLoginMutations(t *testing.T, db *rhiza.DB, directory string) int64 {
	t.Helper()
	result, err := db.Query(t.Context(), rhiza.QueryRequest{
		SQL:         `SELECT 1`,
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Never relax the public reserved-namespace policy. Open only this test's
	// own SQLite file read-only after the public linearizable catch-up above.
	reader, err := driver.Open((&url.URL{Scheme: "file", Path: filepath.Join(directory, "sqlite.db")}).String() + "?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var count int64
	if err := reader.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM _rhiza_idempotency WHERE status='committed'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	t.Logf("committed SQL receipts=%d applied slot=%d", count, result.AppliedSlot)
	return count
}

func TestAccountLoginMutationCounterDistinguishesSeparateWrites(t *testing.T) {
	_, db, directory := testHandlerWithDBAndManagedDirectory(t, false, false)
	before := committedLoginMutations(t, db, directory)
	for _, id := range []string{"login-counter-control-first", "login-counter-control-second"} {
		if _, err := storage.Execute(t.Context(), db, rhiza.ExecuteRequest{
			RequestID: id, SQL: `UPDATE browser_sessions SET expires_at_unix_ms=expires_at_unix_ms WHERE 0`,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if got := committedLoginMutations(t, db, directory) - before; got != 2 {
		t.Fatalf("two separate SQL mutations counted as %d, want 2", got)
	}
}

func accountLoginPage(t *testing.T, h *Handler) (*http.Cookie, string, string) {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/account/login", nil)
	r.RemoteAddr = "203.0.113.8:1234"
	h.AccountLoginHandler(false).ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Sign in to access your account and management pages.") {
		t.Fatalf("GET status=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `name="username" value=""`) {
		t.Fatalf("fresh account login username should default empty: %s", w.Body.String())
	}
	interaction := regexp.MustCompile(`name="interaction" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
	csrf := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
	if len(interaction) != 2 || len(csrf) != 2 || len(w.Result().Cookies()) != 1 {
		t.Fatalf("missing account form fields body=%s cookies=%#v", w.Body.String(), w.Result().Cookies())
	}
	return w.Result().Cookies()[0], interaction[1], csrf[1]
}

func accountLoginPost(cookie *http.Cookie, interaction, csrf, password string) *http.Request {
	return accountLoginPostUser(cookie, interaction, csrf, "alice", password)
}

func accountLoginPostUser(cookie *http.Cookie, interaction, csrf, username, password string) *http.Request {
	form := url.Values{"interaction": {interaction}, "csrf_token": {csrf}, "username": {username}, "password": {password}}
	r := httptest.NewRequest(http.MethodPost, "/account/login", strings.NewReader(form.Encode()))
	r.RemoteAddr = "203.0.113.8:1234"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "http://localhost")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.AddCookie(cookie)
	return r
}

func TestAccountLoginAuthenticatesAndRedirects(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	cookie, interaction, csrf := accountLoginPage(t, h)
	w := httptest.NewRecorder()
	h.AccountLoginHandler(false).ServeHTTP(w, accountLoginPost(cookie, interaction, csrf, "correct password"))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != h.issuer+"/" {
		t.Fatalf("POST status=%d location=%q body=%s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	if len(w.Result().Cookies()) == 0 || w.Result().Cookies()[0].Value == cookie.Value {
		t.Fatal("session was not rotated")
	}
	replay := httptest.NewRecorder()
	h.AccountLoginHandler(false).ServeHTTP(replay, accountLoginPost(cookie, interaction, csrf, "correct password"))
	if replay.Code != http.StatusForbidden || replay.Header().Get("Location") != "" {
		t.Fatalf("replay=%d location=%q", replay.Code, replay.Header().Get("Location"))
	}
}

func TestAccountLoginWrongPasswordKeepsInteraction(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	h.issuer = "http://localhost/prefix"
	cookie, interaction, csrf := accountLoginPage(t, h)

	wrong := httptest.NewRecorder()
	wrongRequest := accountLoginPost(cookie, interaction, csrf, "wrong password")
	wrongRequest.Header.Set("Accept", "text/html")
	h.AccountLoginHandler(false).ServeHTTP(wrong, wrongRequest)
	body := wrong.Body.String()
	for _, want := range []string{`id="login-error" class="auth-error" role="alert"`, `data-i18n="Login failed">Login failed`, "Check your email/username or password", `action="/prefix/account/login"`, `name="interaction" value="` + interaction + `"`, `name="csrf_token" value="` + csrf + `"`, `name="username" value="alice"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("wrong-password page missing %q: %s", want, body)
		}
	}
	if wrong.Code != http.StatusUnauthorized || wrong.Header().Get("Location") != "" || strings.Contains(body, "wrong password") || strings.Contains(body, `action="/auth/login"`) {
		t.Fatalf("wrong password status=%d location=%q body=%q", wrong.Code, wrong.Header().Get("Location"), wrong.Body.String())
	}
	if browser.ValidateCSRFToken(cookie.Value, csrf) != nil {
		t.Fatal("failed login did not retain the valid CSRF binding")
	}

	invalidCSRF := httptest.NewRecorder()
	invalidRequest := accountLoginPost(cookie, interaction, "invalid-csrf", "wrong password")
	invalidRequest.Header.Set("Accept", "text/html")
	h.AccountLoginHandler(false).ServeHTTP(invalidCSRF, invalidRequest)
	if invalidCSRF.Code != http.StatusForbidden || strings.Contains(invalidCSRF.Body.String(), `id="login-form"`) || strings.Contains(invalidCSRF.Body.String(), `name="csrf_token"`) {
		t.Fatalf("invalid CSRF produced a retry form: status=%d body=%q", invalidCSRF.Code, invalidCSRF.Body.String())
	}

	unknown := httptest.NewRecorder()
	unknownRequest := accountLoginPostUser(cookie, interaction, csrf, `nobody"<script>`, "wrong password")
	unknownRequest.Header.Set("Accept", "text/html")
	h.AccountLoginHandler(false).ServeHTTP(unknown, unknownRequest)
	unknownBody := unknown.Body.String()
	for _, want := range []string{`role="alert"`, "Check your email/username or password", `action="/prefix/account/login"`, `name="interaction" value="` + interaction + `"`, `name="csrf_token" value="` + csrf + `"`, `name="username" value="nobody&#34;&lt;script&gt;"`} {
		if !strings.Contains(unknownBody, want) {
			t.Fatalf("unknown-user page missing %q: %s", want, unknownBody)
		}
	}
	if unknown.Code != wrong.Code || strings.Contains(unknownBody, `nobody"<script>`) || strings.Contains(unknownBody, "wrong password") {
		t.Fatalf("known/unknown failure mismatch: known=%d unknown=%d body=%q", wrong.Code, unknown.Code, unknownBody)
	}

	correct := httptest.NewRecorder()
	h.AccountLoginHandler(false).ServeHTTP(correct, accountLoginPost(cookie, interaction, csrf, "correct password"))
	if correct.Code != http.StatusSeeOther || correct.Header().Get("Location") != h.issuer+"/" {
		t.Fatalf("correct password after rejection status=%d location=%q body=%q", correct.Code, correct.Header().Get("Location"), correct.Body.String())
	}
}

func TestAccountLoginSharedInitSessionAndExpiredPassword(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	h.onPasswordExpired = func(context.Context, string) error { return nil }
	cookie, firstInteraction, csrf := accountLoginPage(t, h)
	secondPage := httptest.NewRecorder()
	secondRequest := httptest.NewRequest(http.MethodGet, "/account/login", nil)
	secondRequest.RemoteAddr = "203.0.113.8:1234"
	secondRequest.AddCookie(cookie)
	h.AccountLoginHandler(false).ServeHTTP(secondPage, secondRequest)
	secondInteraction := regexp.MustCompile(`name="interaction" value="([^"]+)"`).FindStringSubmatch(secondPage.Body.String())
	if secondPage.Code != http.StatusOK || len(secondInteraction) != 2 || len(secondPage.Result().Cookies()) != 1 || secondPage.Result().Cookies()[0].Value != cookie.Value {
		t.Fatalf("second tab status=%d cookies=%#v", secondPage.Code, secondPage.Result().Cookies())
	}
	first := httptest.NewRecorder()
	h.AccountLoginHandler(false).ServeHTTP(first, accountLoginPost(cookie, firstInteraction, csrf, "correct password"))
	if first.Code != http.StatusSeeOther {
		t.Fatalf("first tab=%d", first.Code)
	}
	second := httptest.NewRecorder()
	h.AccountLoginHandler(false).ServeHTTP(second, accountLoginPost(cookie, secondInteraction[1], csrf, "correct password"))
	if second.Code != http.StatusForbidden {
		t.Fatalf("second tab=%d", second.Code)
	}

	cookie, interaction, csrf := accountLoginPage(t, h)
	form := url.Values{"interaction": {interaction}, "csrf_token": {csrf}, "username": {"expired"}, "password": {"correct password"}}
	request := httptest.NewRequest(http.MethodPost, "/account/login", strings.NewReader(form.Encode()))
	request.RemoteAddr = "203.0.113.8:1234"
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://localhost")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.AddCookie(cookie)
	expired := httptest.NewRecorder()
	h.AccountLoginHandler(false).ServeHTTP(expired, request)
	if expired.Code != http.StatusForbidden || expired.Body.String() != "Password reset required\n" {
		t.Fatalf("expired status=%d body=%q", expired.Code, expired.Body.String())
	}
}

func TestAccountLoginExistingSessionAndForceMFA(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	peer := "203.0.113.8"
	session, err := h.browser.CreateSession(context.Background(), "user-1", "pwd", time.Now().Add(time.Hour), peer)
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := browser.SessionCookie(h.issuer, session.Token, session.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/account/login", nil)
	r.RemoteAddr = peer + ":1234"
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.AccountLoginHandler(false).ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != h.issuer+"/" {
		t.Fatalf("existing session=%d location=%q", w.Code, w.Header().Get("Location"))
	}
	w = httptest.NewRecorder()
	h.AccountLoginHandler(true).ServeHTTP(w, r)
	if w.Code != http.StatusOK || len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].Value == cookie.Value {
		t.Fatalf("force MFA=%d cookies=%#v", w.Code, w.Result().Cookies())
	}
}

func TestAccountLoginRejectsUntrustedRequestsAndWrongDestination(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	for _, raw := range []string{"?return_url=/account", "?extra=1"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/account/login"+raw, nil)
		r.RemoteAddr = "203.0.113.8:1234"
		h.AccountLoginHandler(false).ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Errorf("query %q status=%d", raw, w.Code)
		}
	}
	for _, name := range []string{"authorization", "raw path"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/account/login", nil)
		r.RemoteAddr = "203.0.113.8:1234"
		if name == "authorization" {
			r.Header.Set("Authorization", "Bearer token")
		} else {
			r.URL.RawPath = r.URL.Path
		}
		h.AccountLoginHandler(false).ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s status=%d", name, w.Code)
		}
	}
	cookie, interaction, csrf := accountLoginPage(t, h)
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Header.Set("Origin", "https://evil.test") },
		func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
	} {
		r := accountLoginPost(cookie, interaction, csrf, "correct password")
		mutate(r)
		w := httptest.NewRecorder()
		h.AccountLoginHandler(false).ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("mutation status=%d", w.Code)
		}
	}
	w := httptest.NewRecorder()
	h.AccountLoginHandler(false).ServeHTTP(w, accountLoginPost(cookie, interaction, "wrong", "correct password"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("CSRF status=%d", w.Code)
	}
	r := accountLoginPost(cookie, interaction, csrf, "correct password")
	r.URL.Path = "/oidc/device/login"
	w = httptest.NewRecorder()
	h.DeviceLoginHandler(false).ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross destination status=%d", w.Code)
	}
}

func TestAccountLoginUsesIssuerPrefixForFixedDestination(t *testing.T) {
	t.Parallel()
	h := testHandler(t)
	h.issuer = "http://localhost/prefix"
	cookie, interaction, csrf := accountLoginPage(t, h)
	w := httptest.NewRecorder()
	h.AccountLoginHandler(false).ServeHTTP(w, accountLoginPost(cookie, interaction, csrf, "correct password"))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "http://localhost/prefix/" {
		t.Fatalf("status=%d location=%q", w.Code, w.Header().Get("Location"))
	}
}

func TestAccountLoginPasswordMutationCount(t *testing.T) {
	h, db, directory := testHandlerWithDBAndManagedDirectory(t, false, false)
	now := time.Now().UTC()
	h.now = func() time.Time { return now }
	// First POST writes the attempt, consume, timing sample and session.
	// Within the sampling interval only the attempt and combined rotation remain.
	// Both the initial login (with due timing sample batched into
	// CompletePasswordLogin) and subsequent logins commit exactly 2 mutations.
	for _, want := range []int64{2, 2} {
		cookie, token, csrf := accountLoginPage(t, h)
		before := committedLoginMutations(t, db, directory)
		w := httptest.NewRecorder()
		h.AccountLoginHandler(false).ServeHTTP(w, accountLoginPost(cookie, token, csrf, "correct password"))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != h.issuer+"/" {
			t.Fatalf("login status %d", w.Code)
		}
		if got := committedLoginMutations(t, db, directory) - before; got != want {
			t.Fatalf("password POST committed %d mutations, want %d", got, want)
		}
		replay := httptest.NewRecorder()
		h.AccountLoginHandler(false).ServeHTTP(replay, accountLoginPost(cookie, token, csrf, "correct password"))
		if replay.Code != http.StatusForbidden {
			t.Fatalf("replay status %d", replay.Code)
		}
	}
}

func TestApprovalLoginRenewsReusedInitSession(t *testing.T) {
	h := testHandler(t)
	h.issuer = "https://issuer.example.test"
	now := time.Now().UTC().Truncate(time.Second)
	h.now = func() time.Time { return now }
	const peer = "203.0.113.8"
	for _, tc := range []struct {
		path    string
		handler http.Handler
	}{
		{"/account/login", h.AccountLoginHandler(false)},
		{"/oidc/device/login?user_code=ABCD1234", h.DeviceLoginHandler(false)},
		{"/account/connection-login?handoff_id=AAAAAAAAAAAAAAAAAAAAAAAA", h.ConnectionHandoffLoginHandler(false)},
	} {
		t.Run(tc.path, func(t *testing.T) {
			init, err := h.browser.CreateInitSession(t.Context(), now.Add(5*time.Minute+46*time.Second), peer)
			if err != nil {
				t.Fatal(err)
			}
			cookie, err := browser.SessionCookie(h.issuer, init.Token, init.ExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodGet, tc.path, nil)
			r.RemoteAddr = peer + ":1234"
			r.AddCookie(cookie)
			w := httptest.NewRecorder()
			tc.handler.ServeHTTP(w, r)
			cookies := w.Result().Cookies()
			if w.Code != 200 || len(cookies) != 1 || cookies[0].Value != init.Token {
				t.Fatalf("session not reused, status=%d", w.Code)
			}
			want := now.Add(15 * time.Minute)
			if !cookies[0].Expires.Equal(want) {
				t.Errorf("cookie expiry=%v want %v", cookies[0].Expires, want)
			}
			session, err := h.browser.LoadSessionReadOnlyForPeer(t.Context(), init.Token, peer)
			if err != nil || !session.ExpiresAt.Equal(want) {
				t.Errorf("session expiry=%v want %v err=%v", session.ExpiresAt, want, err)
			}
			interaction, err := h.browser.LoadAuthorizationInteractionReadOnly(t.Context(), init.Token, interactionToken(t, w.Body.String()))
			if err != nil || !interaction.ExpiresAt.Equal(want) {
				t.Fatalf("interaction expiry=%v want %v err=%v", interaction.ExpiresAt, want, err)
			}
		})
	}
}
