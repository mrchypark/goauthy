package logincollection

import (
	"github.com/mrchypark/goauthy/internal/testbrowser"

	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	cdpwebauthn "github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
	"github.com/mrchypark/goauthy/internal/device"
	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/passkey"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

type deviceBrowserResponseRecorder struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (w *deviceBrowserResponseRecorder) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *deviceBrowserResponseRecorder) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.body.Len() < 1024 {
		_, _ = w.body.Write(body[:min(len(body), 1024-w.body.Len())])
	}
	return w.ResponseWriter.Write(body)
}

func TestUserTableDeviceReviewWithPasskeyMFAInBrowser(t *testing.T) {
	if os.Getenv("GOAUTHY_E2E_USER_TABLE_PASSKEY_UI") != "1" {
		t.Skip("set GOAUTHY_E2E_USER_TABLE_PASSKEY_UI=1 to run with Chromium")
	}
	store, ctx := testStore(t)
	mux := http.NewServeMux()
	var deviceDecisionResponses []string
	var deviceDecisionResponsesMu sync.Mutex
	deviceDecisionDone := make(chan struct{}, 1)
	var sessionToken string
	var sessionTokenMu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/device/verify") {
			mux.ServeHTTP(w, r)
			if r.Method == http.MethodPost && r.URL.Path == "/auth/user-tables/members/login" {
				for _, raw := range w.Header().Values("Set-Cookie") {
					cookie, err := http.ParseSetCookie(raw)
					if err == nil && cookie.Name == "goauthy_lc_session_members" {
						sessionTokenMu.Lock()
						sessionToken = cookie.Value
						sessionTokenMu.Unlock()
					}
				}
			}
			return
		}
		_ = r.ParseForm()
		fields := make([]string, 0, len(r.PostForm))
		for field := range r.PostForm {
			fields = append(fields, field)
		}
		sort.Strings(fields)
		recorder := &deviceBrowserResponseRecorder{ResponseWriter: w}
		mux.ServeHTTP(recorder, r)
		deviceDecisionResponsesMu.Lock()
		body := ""
		if recorder.status >= http.StatusBadRequest {
			body = recorder.body.String()
		}
		deviceDecisionResponses = append(deviceDecisionResponses, fmt.Sprintf("%d fields=%v origin=%q fetch-site=%q referer=%q %q", recorder.status, fields, r.Header.Get("Origin"), r.Header.Get("Sec-Fetch-Site"), r.Header.Get("Referer"), body))
		deviceDecisionResponsesMu.Unlock()
		select {
		case deviceDecisionDone <- struct{}{}:
		default:
		}
	}))
	defer server.Close()
	// Localhost is a secure context for WebAuthn in Chromium.
	base := strings.Replace(server.URL, "127.0.0.1", "localhost", 1)
	h, err := NewHandler(store, base, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ConfigureWebAuthn(passkey.Config{
		RPID: "localhost", RPDisplayName: "GoAuthy", Origins: []string{base}, CookieKey: make([]byte, 32),
	}); err != nil {
		t.Fatal(err)
	}
	oidcEnabled := true
	definition := DefinitionInput{ID: "members", Name: "Members", Identifier: "username", RegistrationEnabled: true, Fields: []Field{}, AuthMethods: []string{"password", "passkey"}, OIDCEnabled: &oidcEnabled}
	if _, err := store.CreateDefinition(ctx, definition, allowAll()); err != nil {
		t.Fatal(err)
	}
	const username, password = "alice", "X7!cobalt-river"
	user, err := store.Register(ctx, definition.ID, RegistrationInput{Identifier: username, Password: password, PasswordConfirmation: password})
	if err != nil {
		t.Fatal(err)
	}
	other := definition
	other.ID, other.Name = "other", "Other"
	if _, err := store.CreateDefinition(ctx, other, allowAll()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Register(ctx, other.ID, RegistrationInput{Identifier: "other", Password: password, PasswordConfirmation: password}); err != nil {
		t.Fatal(err)
	}
	deviceStore := device.NewStore(store.db)
	deviceHandler, err := device.NewHandler(deviceStore, base, func(*http.Request, string, []string) error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux.HandleFunc("GET /auth/user-tables/{collection}/login", h.LoginPage)
	mux.HandleFunc("GET /auth/user-tables/{collection}/account", h.DeviceAccountPage(deviceStore))
	mux.HandleFunc("GET /auth/v1/user-tables/{collection}/me", h.MeAPI)
	mux.HandleFunc("POST /auth/user-tables/{collection}/{mode}", h.SubmitForm)
	mux.HandleFunc("POST /auth/user-tables/{collection}/reauth", h.Reauthenticate)
	mux.HandleFunc("GET /auth/user-tables/{collection}/device/verify", h.DeviceVerificationHandler(deviceStore, deviceHandler))
	mux.HandleFunc("POST /auth/user-tables/{collection}/device/verify", h.DeviceVerificationHandler(deviceStore, deviceHandler))
	mux.HandleFunc("POST /auth/user-tables/{collection}/device/mfa/start", h.DeviceMFAAction(deviceStore, "start"))
	mux.HandleFunc("POST /auth/user-tables/{collection}/device/mfa/finish", h.DeviceMFAAction(deviceStore, "finish"))
	h.MountWebAuthnRoutes(mux)

	browser, closeBrowser := chromedp.NewContext(ctx)
	defer closeBrowser()
	browser, cancel := context.WithTimeout(browser, 45*time.Second)
	defer cancel()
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
	run("sign in for passkey enrollment", chromedp.Navigate(root+"members/login"),
		chromedp.SetValue(`input[name=identifier]`, username), chromedp.SetValue(`input[name=password]`, password),
		chromedp.Click(chromedp.CSS(`form[action$="/login"] button[type=submit]`)), chromedp.WaitVisible(chromedp.CSS("#table-passkey-register")))
	run("confirm enrollment identity", chromedp.SetValue(`[data-reauth-method=password] input`, password),
		chromedp.Click(chromedp.CSS(`[data-reauth-method=password] button`)),
		chromedp.Poll[chromedp.Void](`document.querySelector("#table-reauth-status")?.textContent.startsWith("Identity confirmed.")`))
	run("enroll passkey", chromedp.SetValue(`#table-passkey-register input[name=name]`, "Device review passkey"),
		chromedp.Click(chromedp.CSS("#table-passkey-register button")), chromedp.WaitReady(chromedp.CSS("[data-passkey-remove]")))
	definition.ForceMFA = true
	if _, err := store.UpdateDefinition(ctx, definition.ID, 1, definition, allowAll()); err != nil {
		t.Fatal(err)
	}
	sessionTokenMu.Lock()
	bearer := sessionToken
	sessionTokenMu.Unlock()
	if bearer == "" {
		t.Fatal("browser login did not set a table session cookie")
	}
	var meStatus int
	meRequest := fmt.Sprintf(`fetch('/auth/v1/user-tables/members/me', {headers: {Authorization: 'Bearer ' + %q}}).then(response => response.status)`, bearer)
	run("deny pending session from me", chromedp.Navigate(root+"members/account"), chromedp.WaitVisible(chromedp.CSS("#verify-direct-passkey")), testbrowser.Evaluate(meRequest, &meStatus, chromedp.EvalAsValue, chromedp.EvalAwaitPromise))
	if meStatus != http.StatusUnauthorized {
		t.Fatalf("pending session me status=%d", meStatus)
	}
	run("complete direct passkey MFA", chromedp.Click(chromedp.CSS("#verify-direct-passkey")), chromedp.WaitReady(chromedp.CSS("#table-passkey-register")), testbrowser.Evaluate(meRequest, &meStatus, chromedp.EvalAsValue, chromedp.EvalAwaitPromise))
	if meStatus != http.StatusOK {
		t.Fatalf("active session me status=%d", meStatus)
	}
	if _, err := storage.Execute(ctx, store.db, rhiza.ExecuteRequest{RequestID: "table-device-browser-client", SQL: `INSERT INTO managed_oauth_clients(id,generation,revision,enabled,deleted,metadata_json,force_mfa) VALUES('table-device-browser','generation',1,1,0,'{"user_table_id":"members"}',0)`}); err != nil {
		t.Fatal(err)
	}
	grant, err := deviceStore.CreateWithBinding(ctx, "table-device-browser", []string{"openid"}, device.ClientBinding{ID: "table-device-browser", Generation: "generation", Revision: 1, UserTableID: definition.ID}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}

	otherReview := root + "other/device/verify?user_code=" + grant.UserCode
	run("reject review from another table", chromedp.Navigate(otherReview), chromedp.Poll[chromedp.Void](`document.body.textContent.includes("This code is unavailable")`))
	var reviewState struct {
		Client  bool `json:"client"`
		Passkey bool `json:"passkey"`
	}
	run("open table-bound device review", chromedp.Navigate(root+"members/device/verify?user_code="+grant.UserCode), chromedp.WaitReady(chromedp.CSS("body")), testbrowser.Evaluate(`({client: !!document.querySelector('#device-client'), passkey: !!document.querySelector('#verify-passkey')})`, &reviewState, chromedp.EvalAsValue))
	if !reviewState.Passkey {
		t.Fatalf("device review did not require a passkey: state=%+v", reviewState)
	}
	run("verify device review with passkey", chromedp.Click(chromedp.CSS("#verify-passkey")), chromedp.WaitVisible(chromedp.CSS("#device-client")))
	run("approve device review", chromedp.Click(chromedp.CSS(`button[name=action][value=approve]`)))
	select {
	case <-deviceDecisionDone:
	case <-time.After(2 * time.Second):
		t.Fatal("device approval did not reach the server")
	}

	poll, err := deviceStore.Poll(ctx, grant.DeviceCode, "table-device-browser", time.Now().UTC())
	if err != nil || poll.Status != device.StatusClaimed || poll.UserTableID != definition.ID || poll.Subject != oauth.UserTableSubject(definition.ID, user.ID) || poll.SourceSessionDigest == "" || !poll.MFAVerified {
		deviceDecisionResponsesMu.Lock()
		responses := append([]string(nil), deviceDecisionResponses...)
		deviceDecisionResponsesMu.Unlock()
		t.Fatalf("poll=%+v err=%v device responses=%v", poll, err, responses)
	}
	reset, err := store.AdminResetUserMFA(ctx, definition.ID, user.ID, allowAll())
	if err != nil || !reset.RecoveryUntil.After(time.Now().UTC()) {
		t.Fatalf("MFA reset=%+v err=%v", reset, err)
	}
	replayGrant, err := deviceStore.CreateWithBinding(ctx, "table-device-browser", []string{"openid"}, device.ClientBinding{ID: "table-device-browser", Generation: "generation", Revision: 1, UserTableID: definition.ID}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	var replayLocation string
	run("reject pre-reset session on new MFA epoch", chromedp.Navigate(root+"members/device/verify?user_code="+replayGrant.UserCode), chromedp.WaitVisible(chromedp.CSS(`form[action$="/login"]`)), testbrowser.Save(&replayLocation, chromedp.Location()))
	if !strings.HasSuffix(replayLocation, "/auth/user-tables/members/login") {
		t.Fatalf("replayed review location=%q", replayLocation)
	}
	replayPoll, err := deviceStore.Poll(ctx, replayGrant.DeviceCode, "table-device-browser", time.Now().UTC())
	if err != nil || replayPoll.Status != device.StatusPending {
		t.Fatalf("replayed poll=%+v err=%v", replayPoll, err)
	}
}
