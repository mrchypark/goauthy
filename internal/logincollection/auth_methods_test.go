package logincollection

import (
	"github.com/mrchypark/goauthy/internal/testbrowser"

	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/runtime"
	cdpwebauthn "github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/passkey"
	"github.com/mrchypark/goauthy/internal/recovery"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

type capturingOTP struct {
	*recovery.OTPService
	subject, recipient, code string
}

type passkeyBrowserAuthorizationServer struct{ oidcAuthorizationServerStub }

func (*passkeyBrowserAuthorizationServer) CompleteUserTableAuthorization(w http.ResponseWriter, r *http.Request, _, _ string, _ []string, _ time.Time, _, _ string) {
	http.Redirect(w, r, "/oidc/done", http.StatusSeeOther)
}

func (o *capturingOTP) SendOTPForSubject(ctx context.Context, subject, email, _ string, _ time.Time) error {
	o.subject, o.recipient = subject, email
	var err error
	o.code, err = o.GenerateOTP(ctx, subject)
	return err
}

func (o *capturingOTP) VerifyOTPCode(ctx context.Context, subject, code string) (bool, error) {
	return o.VerifyOTP(ctx, subject, code)
}

func TestUserTableEmailOTP(t *testing.T) {
	store, handler, mux, ctx := testHandler(t)
	mux.HandleFunc("POST /auth/v1/user-tables/{collection}/email-otp/request", handler.RequestEmailOTPAPI)
	service, err := recovery.NewOTPService(store.db)
	if err != nil {
		t.Fatal(err)
	}
	otp := &capturingOTP{OTPService: service}
	def := DefinitionInput{ID: "otp-email", Name: "Email OTP", Identifier: "email", RegistrationEnabled: true, Fields: []Field{}, AuthMethods: []string{"email_otp"}}
	if _, err := store.CreateDefinition(ctx, def, allowAll()); err == nil {
		t.Fatal("enabled email OTP without a sender")
	}
	store.ConfigureEmailOTP(otp)
	username := def
	username.Identifier = "username"
	if _, err := store.CreateDefinition(ctx, username, allowAll()); err == nil {
		t.Fatal("enabled email OTP on a username table")
	}
	email := "alice@example.test"
	for _, id := range []string{"otp-email", "otp-other"} {
		def.ID = id
		if _, err := store.CreateDefinition(ctx, def, allowAll()); err != nil {
			t.Fatal(err)
		}
		if err := store.RequestSignupEmailOTP(ctx, id, email, "en"); err != nil {
			t.Fatal(err)
		}
		if _, err := store.Register(ctx, id, RegistrationInput{Identifier: email, EmailCode: otp.code}); err != nil {
			t.Fatal(err)
		}
	}
	post := func(path string, body map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}
	otp.recipient = ""
	const api = "/auth/v1/user-tables/"
	request := func(email string) int {
		return post(api+"otp-email/email-otp/request", map[string]string{"identifier": email}).Code
	}
	if got := request("missing@example.test"); got != http.StatusAccepted || otp.recipient != "" {
		t.Fatalf("unknown account response = %d, recipient = %q", got, otp.recipient)
	}
	if got := request(email); got != http.StatusAccepted || otp.recipient != email || len(otp.code) != 6 {
		t.Fatalf("request response = %d, recipient = %q", got, otp.recipient)
	}
	verify := func(id string) *httptest.ResponseRecorder {
		return post(api+id+"/login", map[string]string{"identifier": email, "method": "email_otp", "code": otp.code})
	}
	if got := verify("otp-other").Code; got != http.StatusUnauthorized {
		t.Fatalf("other table response = %d", got)
	}
	signedIn := verify("otp-email")
	var session LoginSession
	if signedIn.Code != http.StatusOK || json.Unmarshal(signedIn.Body.Bytes(), &session) != nil || session.Method != "email_otp" {
		t.Fatalf("login response = %d, method = %q", signedIn.Code, session.Method)
	}
	if _, err := store.UserForToken(ctx, "otp-email", session.Token); err != nil {
		t.Fatal(err)
	}
	if got := verify("otp-email").Code; got != http.StatusUnauthorized {
		t.Fatalf("replay response = %d", got)
	}
	if got := request(email); got != http.StatusAccepted {
		t.Fatalf("second OTP request response = %d", got)
	}
	if _, err := storage.Execute(ctx, store.db, rhiza.ExecuteRequest{
		RequestID: "test-expire-table-otp",
		SQL:       "UPDATE identity_email_otp SET expires_at_unix_ms=1 WHERE subject=?", Args: []any{otp.subject},
	}); err != nil {
		t.Fatal(err)
	}
	if got := verify("otp-email").Code; got != http.StatusUnauthorized {
		t.Fatalf("expired code response = %d", got)
	}
}

func TestUserTablePasskeyBrowser(t *testing.T) {
	if os.Getenv("GOAUTHY_E2E_USER_TABLE_PASSKEY_UI") != "1" {
		t.Skip("set GOAUTHY_E2E_USER_TABLE_PASSKEY_UI=1 to run with Chromium")
	}
	store, ctx := testStore(t)
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()
	// Localhost is a secure context for WebAuthn in Chromium.
	base := strings.Replace(server.URL, "127.0.0.1", "localhost", 1)
	h, err := NewHandler(store, base, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("GET /auth/user-tables/{collection}/login", h.LoginPage)
	mux.HandleFunc("GET /auth/user-tables/{collection}/account", h.AccountPage)
	mux.HandleFunc("POST /auth/user-tables/{collection}/{mode}", h.SubmitForm)
	h.MountWebAuthnRoutes(mux)
	mux.HandleFunc("POST /auth/user-tables/{collection}/reauth", h.Reauthenticate)
	mux.HandleFunc("GET /auth/user-tables/{collection}/authorize", h.AuthorizeOIDC)
	mux.HandleFunc("POST /auth/user-tables/{collection}/authorize", h.AuthorizeOIDC)
	authorization := &passkeyBrowserAuthorizationServer{oidcAuthorizationServerStub{request: oauth.AuthorizationRequest{ClientID: "client", UserTableID: "members", RequestedScopes: []string{"openid"}, Prompt: []string{"login"}}}}
	if err := h.ConfigureOIDCAuthorization(authorization, store); err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("GET /oidc/authorize", func(w http.ResponseWriter, r *http.Request) { h.StartOIDCAuthorization(w, r, authorization.request) })
	mux.HandleFunc("GET /oidc/done", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`<p id="oidc-complete">Signed in</p>`))
	})
	if err := store.ConfigureWebAuthn(passkey.Config{
		RPID: "localhost", RPDisplayName: "GoAuthy", Origins: []string{base}, CookieKey: make([]byte, 32),
	}); err != nil {
		t.Fatal(err)
	}
	oidcEnabled := true
	def := DefinitionInput{ID: "members", Name: "Members", Identifier: "username", RegistrationEnabled: true, Fields: []Field{}, AuthMethods: []string{"password", "passkey"}, OIDCEnabled: &oidcEnabled}
	if _, err := store.CreateDefinition(ctx, def, allowAll()); err != nil {
		t.Fatal(err)
	}
	const username, password = "alice", "X7!cobalt-river"
	if _, err := store.Register(ctx, def.ID, RegistrationInput{Identifier: username, Password: password, PasswordConfirmation: password}); err != nil {
		t.Fatal(err)
	}
	def.ID, def.Name = "other", "Other"
	if _, err := store.CreateDefinition(ctx, def, allowAll()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Register(ctx, def.ID, RegistrationInput{Identifier: username, Password: password, PasswordConfirmation: password}); err != nil {
		t.Fatal(err)
	}

	browser, closeBrowser := chromedp.NewContext(ctx)
	defer closeBrowser()
	browser, cancel := context.WithTimeout(browser, 30*time.Second)
	defer cancel()
	chromedp.Listen(browser, func(event any) {
		if failure, ok := event.(*runtime.EventExceptionThrown); ok {
			t.Logf("browser exception: %v", failure.ExceptionDetails)
		}
	})
	run := func(step string, actions ...chromedp.Action[chromedp.Void]) {
		t.Helper()
		if err := chromedp.Do(browser, actions...); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
	}
	run("enable virtual passkey", chromedp.Func(func(c context.Context, _ *chromedp.Target) error {
		if err := chromedp.Do(c, testbrowser.Command(cdpwebauthn.Enable, cdpwebauthn.EnableParams{})); err != nil {
			return err
		}
		_, err := chromedp.Call(c, cdpwebauthn.AddVirtualAuthenticator, cdpwebauthn.AddVirtualAuthenticatorParams{Options: &cdpwebauthn.VirtualAuthenticatorOptions{
			Protocol: cdpwebauthn.AuthenticatorProtocolCtap2, Ctap2version: cdpwebauthn.Ctap2versionCtap21,
			Transport: cdpwebauthn.AuthenticatorTransportInternal, HasResidentKey: true, HasUserVerification: true,
			IsUserVerified: true, AutomaticPresenceSimulation: true,
		}})
		return err
	}))
	root := base + "/auth/user-tables/"
	run("sign in with password", chromedp.Navigate(root+"members/login"),
		chromedp.SetValue(`input[name=identifier]`, username), chromedp.SetValue(`input[name=password]`, password),
		chromedp.Click(chromedp.CSS(`form[action$="/login"] button[type=submit]`)), chromedp.WaitVisible(chromedp.CSS("#table-passkey-register")))
	const keyName = "My passkey"
	run("session alone cannot register a passkey",
		chromedp.SetValue(`#table-passkey-register input[name=name]`, keyName),
		chromedp.Click(chromedp.CSS("#table-passkey-register button")),
		chromedp.Poll[chromedp.Void](`document.querySelector("#table-passkey-status").textContent === "Confirm your identity before changing a passkey."`))
	run("confirm the current password",
		chromedp.SetValue(`[data-reauth-method=password] input`, password),
		chromedp.Click(chromedp.CSS(`[data-reauth-method=password] button`)),
		chromedp.Poll[chromedp.Void](`document.querySelector("#table-reauth-status").textContent.startsWith("Identity confirmed.")`))
	run("register a resident passkey",
		chromedp.SetValue(`#table-passkey-register input[name=name]`, keyName),
		chromedp.Click(chromedp.CSS("#table-passkey-register button")), chromedp.WaitReady(chromedp.CSS("[data-passkey-remove]")))
	run("complete forced OIDC login with a passkey", chromedp.Navigate(base+"/oidc/authorize?client_id=client"), chromedp.WaitVisible(chromedp.CSS("#table-passkey-login")), chromedp.Click(chromedp.CSS("#table-passkey-login")), chromedp.WaitVisible(chromedp.CSS("#oidc-complete")))
	run("return to account", chromedp.Navigate(root+"members/account"), chromedp.WaitReady(chromedp.CSS("[data-passkey-remove]")))
	run("sign out", chromedp.Click(chromedp.CSS(`form[action$="/logout"] button`)), chromedp.WaitVisible(chromedp.CSS("#table-passkey-login")))
	run("reject a passkey from another table", chromedp.Navigate(root+"other/login"), chromedp.Click(chromedp.CSS("#table-passkey-login")),
		chromedp.Poll[chromedp.Void](`document.querySelector("#table-passkey-status").textContent === "Could not sign in with this passkey."`))
	run("sign in with a discoverable passkey", chromedp.Navigate(root+"members/login"), chromedp.Click(chromedp.CSS("#table-passkey-login")),
		chromedp.WaitVisible(chromedp.CSS(".auth-account-identifier")))
	run("session alone cannot remove a passkey",
		chromedp.Click(chromedp.CSS("[data-passkey-remove]")),
		chromedp.Poll[chromedp.Void](`document.querySelector("#table-passkey-status").textContent === "Confirm your identity before changing a passkey."`))
	run("reauthenticate with the registered passkey",
		chromedp.Click(chromedp.CSS("#table-passkey-reauth")),
		chromedp.Poll[chromedp.Void](`document.querySelector("#table-reauth-status").textContent.startsWith("Identity confirmed.")`))
	run("remove passkey", chromedp.Click(chromedp.CSS("[data-passkey-remove]")), chromedp.WaitNotPresent(chromedp.CSS("[data-passkey-remove]")))
}

func TestUserTableEmailOTPForm(t *testing.T) {
	store, _, mux, ctx := testHandler(t)
	service, err := recovery.NewOTPService(store.db)
	if err != nil {
		t.Fatal(err)
	}
	otp := &capturingOTP{OTPService: service}
	store.ConfigureEmailOTP(otp)
	def := DefinitionInput{ID: "email-otp", Name: "Email", Identifier: "email", RegistrationEnabled: true, Fields: []Field{}, AuthMethods: []string{"email_otp"}}
	if _, err := store.CreateDefinition(ctx, def, allowAll()); err != nil {
		t.Fatal(err)
	}
	const email = "alice@example.test"
	if err := store.RequestSignupEmailOTP(ctx, def.ID, email, "en"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Register(ctx, def.ID, RegistrationInput{Identifier: email, EmailCode: otp.code}); err != nil {
		t.Fatal(err)
	}
	const path = "/auth/user-tables/email-otp/login"
	page := httptest.NewRecorder()
	mux.ServeHTTP(page, httptest.NewRequest(http.MethodGet, path, nil))
	cookie := page.Result().Cookies()[0]
	post := func(field, value string) *httptest.ResponseRecorder {
		t.Helper()
		values := url.Values{"csrf_token": {cookie.Value}, "method": {"email_otp"}, "identifier": {email}, field: {value}}
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(cookie)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}
	issued := post("send_code", "1")
	if issued.Code != http.StatusOK || !strings.Contains(issued.Body.String(), `autocomplete="one-time-code"`) {
		t.Fatalf("send response = %d, missing code field", issued.Code)
	}
	cookie = issued.Result().Cookies()[0]
	signedIn := post("code", otp.code)
	if signedIn.Code != http.StatusSeeOther || signedIn.Header().Get("Location") != "/auth/user-tables/email-otp/account" {
		t.Fatalf("verify response = %d, redirect = %q", signedIn.Code, signedIn.Header().Get("Location"))
	}
}
