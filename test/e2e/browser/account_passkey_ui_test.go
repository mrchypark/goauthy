package browser

import (
	"github.com/chromedp/cdproto/cdp"

	"github.com/mrchypark/goauthy/internal/testbrowser"

	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cdpbrowser "github.com/chromedp/cdproto/browser"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	cdpwebauthn "github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
	accountbrowser "github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/device"
)

// TestAccountPasskeyUIAcrossPods exercises the ordinary user's shipped
// dashboard, including real WebAuthn ceremonies in Chromium. It is opt-in
// because it needs a deployed passkey-enabled fixture.
func TestAccountPasskeyUIAcrossPods(t *testing.T) {
	if os.Getenv("GOAUTHY_E2E_ACCOUNT_PASSKEY_UI") != "1" {
		t.Skip("set GOAUTHY_E2E_ACCOUNT_PASSKEY_UI=1 to run account passkey UI E2E")
	}
	primary, secondary, adminUser, adminPassword, clientSecret := browserE2EConfig(t)
	tertiary := requiredE2EURL(t, "GOAUTHY_E2E_TERTIARY_URL")
	nodes := []string{primary, secondary, tertiary}
	admin := newBrowserClient(t)
	_, adminCookie := loginForCode(t, admin, primary, secondary, defaultRedirectURI, pkceChallenge(pkceVerifier(t)), adminUser, adminPassword, "account-passkey-ui-admin")
	csrf, err := accountbrowser.DeriveCSRFToken(adminCookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	adminHeaders := map[string]string{"Content-Type": "application/json", "Sec-Fetch-Site": "same-origin", "X-CSRF-Token": csrf}
	email := "account-passkey-ui-" + strings.ToLower(strings.ReplaceAll(adminUser, "@", "-")) + "@goauthy.e2e"
	password := "Account-Passkey-Initial-1A"
	created := do(t, admin, http.MethodPost, primary+"/auth/v1/users", bytes.NewBufferString(`{"email":"`+email+`","language":"en","roles":[]}`), adminHeaders)
	var user struct {
		ID string `json:"id"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(created.Body, 16<<10)).Decode(&user)
	created.Body.Close()
	if created.StatusCode != http.StatusOK || decodeErr != nil || user.ID == "" {
		t.Fatalf("ordinary user create status=%d id=%q err=%v", created.StatusCode, user.ID, decodeErr)
	}
	t.Cleanup(func() {
		response := do(t, admin, http.MethodDelete, primary+"/auth/v1/users/"+url.PathEscape(user.ID), nil, adminHeaders)
		response.Body.Close()
		if response.StatusCode != http.StatusNoContent {
			t.Errorf("ordinary user cleanup status=%d", response.StatusCode)
		}
	})
	profile, _ := json.Marshal(map[string]any{"email": email, "given_name": "Passkey", "family_name": "Member", "roles": []string{}, "enabled": true, "email_verified": true, "password": password})
	activated := do(t, admin, http.MethodPut, primary+"/auth/v1/users/"+url.PathEscape(user.ID), bytes.NewReader(profile), adminHeaders)
	activated.Body.Close()
	if activated.StatusCode != http.StatusOK {
		t.Fatalf("ordinary user activation status=%d", activated.StatusCode)
	}

	ordinary := newBrowserClient(t)
	_, _ = loginForCode(t, ordinary, primary, secondary, defaultRedirectURI, pkceChallenge(pkceVerifier(t)), email, password, "account-passkey-ui-user")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	auth := newAccountPasskeyAuthenticator(t, ctx)
	var dialogReply atomic.Value
	dialogReply.Store("")
	chromedp.Listen(auth.ctx, func(ev interface{}) {
		if dialog, ok := ev.(*page.EventJavascriptDialogOpening); ok {
			want := dialogReply.Load().(string)
			accept := want != "" && dialog.Message == want
			go func() {
				_ = chromedp.Do(auth.ctx, testbrowser.Command(page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: accept}))
			}()
		}
	})
	setPasskeyBrowserCookies(t, auth.ctx, primary, ordinary.Jar.Cookies(mustE2EURL(t, primary+"/account/")))

	if err := chromedp.Do(auth.ctx, chromedp.Navigate(primary+"/account"), chromedp.WaitVisible(`#passkeys-section`), chromedp.Poll[chromedp.Void](`!document.querySelector('#passkeys-section')?.hidden && document.querySelector('#passkeys-list')?.textContent?.includes('No passkeys registered.') && !document.querySelector('#passkey-add')?.disabled`)); err != nil {
		t.Fatalf("account passkey controls: %v", err)
	}
	dialogReply.Store("Enter your current password to authorize this change:")
	addPasskeyUI(t, auth.ctx, "First UI key", password, "Passkey added.")
	assertPasskeyNames(t, ordinary, nodes, user.ID, []string{"First UI key"})
	credentials := auth.credentials(t)
	if len(credentials) != 1 {
		t.Fatalf("virtual authenticator credentials after first registration=%d, want 1", len(credentials))
	}

	dialogReply.Store("")
	addPasskeyUI(t, auth.ctx, "Second UI key", "", "Passkey added.")
	assertPasskeyNames(t, ordinary, nodes, user.ID, []string{"First UI key", "Second UI key"})
	credentials = auth.credentials(t)
	if len(credentials) != 2 {
		t.Fatalf("virtual authenticator credentials after second registration=%d, want 2", len(credentials))
	}

	// The empty-name path is a real UI validation/error result, without creating
	// a ceremony or mutating server state.
	if err := chromedp.Do(auth.ctx, chromedp.Poll[chromedp.Void](`document.querySelector('#passkey-name')?.value === '' && !document.querySelector('#passkey-add')?.disabled`), chromedp.Click(`#passkey-add`), chromedp.Poll[chromedp.Void](`document.querySelector('#passkey-status')?.textContent === 'Enter a name for this passkey.'`)); err != nil {
		t.Fatalf("passkey validation path: %v", err)
	}
	dialogReply.Store("Remove passkey “First UI key”?")
	deletePasskeyUI(t, auth.ctx, "First UI key")
	assertPasskeyNames(t, ordinary, nodes, user.ID, []string{"Second UI key"})
	if err := chromedp.Do(auth.ctx, chromedp.Navigate(secondary+"/account"), chromedp.WaitVisible(`#passkeys-list`), chromedp.Poll[chromedp.Void](`document.querySelector('#passkeys-list')?.textContent?.includes('Second UI key') && !document.querySelector('#passkeys-list')?.textContent?.includes('First UI key')`)); err != nil {
		t.Fatalf("secondary account passkey list: %v", err)
	}

	if os.Getenv("GOAUTHY_E2E_DEVICE_LOGIN_FLOW") == "1" {
		checkDeviceApprovalLoginUI(t, auth.ctx, primary, secondary, email, password, clientSecret, user.ID)
		// Restore the account session promoted to MFA by UV registration only
		// for conversion. The next login helper clears every browser cookie.
		setPasskeyBrowserCookies(t, auth.ctx, primary, ordinary.Jar.Cookies(mustE2EURL(t, primary+"/account/")))
		dialogReply.Store("Turn off password sign-in for this account?")
		if err := chromedp.Do(auth.ctx, chromedp.Navigate(primary+"/account"),
			chromedp.Poll[chromedp.Void](`document.querySelector('#passwordless-convert')?.disabled === false`),
			chromedp.Click(`#passwordless-convert`),
			chromedp.Poll[chromedp.Void](`document.querySelector('#passwordless-status')?.textContent === 'Password sign-in disabled.'`),
		); err != nil {
			t.Fatalf("Device passkey-only fixture conversion: %v", err)
		}
		assertAccountFeatures(t, ordinary, primary, user.ID, false)
		assertPasswordLogin(t, primary, secondary, email, "device-converted-password", password, http.StatusUnauthorized)
		dialogReply.Store("")
		checkDeviceApprovalLoginUI(t, auth.ctx, primary, secondary, email, "", clientSecret, user.ID)
	}
}

// Reuse the credential registered through the account UI, but remove all browser
// sessions so each approval entry must authenticate afresh. An empty password
// selects the real WebAuthn ceremony; otherwise use the native password form.
func checkDeviceApprovalLoginUI(t *testing.T, ctx context.Context, primary, secondary, username, password, secret, expectedSubject string) {
	t.Helper()
	client := newBrowserClient(t)
	grant := startDeviceAuthorizationOffline(t, client, primary, "goauthy-dev", secret)
	login := chromedp.Steps(chromedp.Click(`#passkey-btn`))
	if password != "" {
		login = chromedp.Steps(chromedp.SetValue(`input[name="password"]`, password), chromedp.Click(`#login-form button[type="submit"]`))
	}
	var reviewedCode string
	if err := chromedp.Do(ctx,
		testbrowser.Command(network.ClearBrowserCookies, cdp.Empty{}),
		chromedp.Navigate(grant.VerificationURIComplete),
		chromedp.WaitVisible(`#passkey-btn`),
		chromedp.SetValue(`input[name="username"]`, username),
		login,
		chromedp.WaitVisible(`button[name="action"][value="approve"]`), testbrowser.Save(&reviewedCode, chromedp.Value(`input[name="user_code"]`)),
	); err != nil {
		t.Fatalf("cold Device approval login: %v", err)
	}
	if device.NormalizeUserCode(reviewedCode) != device.NormalizeUserCode(grant.UserCode) {
		t.Fatal("login changed the Device approval target")
	}
	assertDeviceTokenError(t, client, secondary, secret, grant.DeviceCode, "authorization_pending")
	// RFC 8628 requires the returned polling interval even after user approval.
	nextPoll := time.NewTimer(time.Duration(grant.Interval+1) * time.Second)
	defer nextPoll.Stop()
	if err := chromedp.Do(ctx,
		chromedp.Click(`button[name="action"][value="approve"]`),
		chromedp.WaitVisible(chromedp.Search(`//pre[normalize-space(.)='Device approved']`)),
	); err != nil {
		t.Fatalf("explicit Device approval: %v", err)
	}
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-nextPoll.C:
	}
	tokens := deviceToken(t, client, secondary, secret, grant.DeviceCode)
	if tokens.AccessToken == "" || tokens.RefreshToken == "" {
		t.Fatal("approved Device did not issue tokens")
	}
	if tokenSubject(t, client, secondary, secret, tokens.AccessToken) != expectedSubject {
		t.Fatal("Device token belongs to a different account")
	}
	assertDeviceTokenError(t, client, secondary, secret, grant.DeviceCode, "expired_token")
}

func requiredE2EURL(t *testing.T, name string) string {
	t.Helper()
	raw := os.Getenv(name)
	if raw == "" {
		t.Fatalf("missing %s", name)
	}
	return raw
}

func mustE2EURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

type accountPasskeyAuthenticator struct {
	ctx context.Context
	id  cdpwebauthn.AuthenticatorID
}

func newAccountPasskeyAuthenticator(t *testing.T, parent context.Context) *accountPasskeyAuthenticator {
	t.Helper()
	alloc, cancelAlloc := chromedp.NewExecAllocator(parent, append(chromedp.DefaultExecAllocatorOptions[:], chromedp.Flag("headless", true), chromedp.Flag("no-first-run", true))...)
	ctx, cancel := chromedp.NewContext(alloc)
	a := &accountPasskeyAuthenticator{ctx: ctx}
	t.Cleanup(func() { cancel(); cancelAlloc() })
	if err := chromedp.Do(ctx, chromedp.Func(func(c context.Context, _ *chromedp.Target) error {
		if _, err := chromedp.Call(c, cdpbrowser.GetVersion, cdp.Empty{}); err != nil {
			return err
		}
		if err := chromedp.Do(c, testbrowser.Command(cdpwebauthn.Enable, cdpwebauthn.EnableParams{})); err != nil {
			return err
		}
		var err error
		result, err := chromedp.Call(c, cdpwebauthn.AddVirtualAuthenticator, cdpwebauthn.AddVirtualAuthenticatorParams{Options: &cdpwebauthn.VirtualAuthenticatorOptions{Protocol: cdpwebauthn.AuthenticatorProtocolCtap2, Ctap2version: cdpwebauthn.Ctap2versionCtap21, Transport: cdpwebauthn.AuthenticatorTransportInternal, HasResidentKey: true, HasUserVerification: true, IsUserVerified: true, AutomaticPresenceSimulation: true}})
		a.id = result.AuthenticatorID
		return err
	})); err != nil {
		t.Fatalf("Chrome virtual authenticator: %v", err)
	}
	return a
}

func (a *accountPasskeyAuthenticator) credentials(t *testing.T) []*cdpwebauthn.Credential {
	t.Helper()
	var got []*cdpwebauthn.Credential
	if err := chromedp.Do(a.ctx, chromedp.Func(func(c context.Context, _ *chromedp.Target) error {
		var err error
		result, err := chromedp.Call(c, cdpwebauthn.GetCredentials, cdpwebauthn.GetCredentialsParams{AuthenticatorID: a.id})
		got = result.Credentials
		return err
	})); err != nil {
		t.Fatal(err)
	}
	return got
}

func setPasskeyBrowserCookies(t *testing.T, ctx context.Context, base string, cookies []*http.Cookie) {
	t.Helper()
	if err := chromedp.Do(ctx, englishUILocale(base), chromedp.Navigate(base)); err != nil {
		t.Fatal(err)
	}
	for _, cookie := range cookies {
		c := cookie
		if err := chromedp.Do(ctx, chromedp.Func(func(x context.Context, _ *chromedp.Target) error {
			return chromedp.Do(x, testbrowser.Command(network.SetCookie, network.SetCookieParams{Secure: new(c.Secure), HTTPOnly: new(c.HttpOnly), URL: base + c.Path, Name: c.Name, Value: c.Value}))
		})); err != nil {
			t.Fatal(err)
		}
	}
}

func addPasskeyUI(t *testing.T, ctx context.Context, name, password, status string) {
	t.Helper()
	actions := []chromedp.Action[chromedp.Void]{chromedp.SetValue(`#passkey-name`, name)}
	if password != "" {
		actions = append(actions, chromedp.SetValue(`#passkey-current-password`, password))
	}
	actions = append(actions, chromedp.Click(`#passkey-add`), chromedp.Poll[chromedp.Void](`document.querySelector('#passkey-status')?.textContent === '`+status+`' && !document.querySelector('#passkey-add')?.disabled && document.querySelector('#passkey-name')?.value === ''`))
	if err := chromedp.Do(ctx, actions...); err != nil {
		t.Fatalf("add passkey %q: %v", name, err)
	}
}

func deletePasskeyUI(t *testing.T, ctx context.Context, name string) {
	t.Helper()
	selector := `button[data-passkey-delete="` + name + `"]`
	var result string
	if err := chromedp.Do(ctx, chromedp.Click(selector), chromedp.Poll[chromedp.Void](`document.querySelector('#passkey-status')?.textContent === 'Passkey removed.' || document.querySelector('#passkey-status')?.classList.contains('error')`), testbrowser.Save(&result, chromedp.TextContent(`#passkey-status`))); err != nil {
		t.Fatalf("delete passkey %q: %v", name, err)
	}
	if result != "Passkey removed." {
		t.Fatalf("delete passkey %q result: %s", name, result)
	}
	if err := chromedp.Do(ctx, chromedp.WaitNotPresent(selector)); err != nil {
		t.Fatal(err)
	}
}

func assertPasskeyNames(t *testing.T, client *http.Client, nodes []string, subject string, want []string) {
	t.Helper()
	for _, base := range nodes {
		response := do(t, client, http.MethodGet, base+"/auth/v1/users/"+url.PathEscape(subject)+"/webauthn", nil, map[string]string{"Sec-Fetch-Site": "same-origin"})
		var rows []struct {
			Name string `json:"name"`
		}
		err := json.NewDecoder(io.LimitReader(response.Body, 16<<10)).Decode(&rows)
		response.Body.Close()
		got := make([]string, 0, len(rows))
		for _, row := range rows {
			got = append(got, row.Name)
		}
		if response.StatusCode != http.StatusOK || err != nil || !slices.Equal(got, want) {
			t.Fatalf("passkey list node=%s status=%d names=%v want=%v err=%v", base, response.StatusCode, got, want, err)
		}
	}
}
