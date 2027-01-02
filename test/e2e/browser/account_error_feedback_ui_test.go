package browser

import (
	"github.com/chromedp/cdproto/cdp"

	"github.com/mrchypark/goauthy/internal/testbrowser"

	"context"

	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

func TestAccountErrorFeedbackUI(t *testing.T) {
	if os.Getenv("GOAUTHY_E2E_ACCOUNT_ERROR_UI") != "1" {
		t.Skip("set GOAUTHY_E2E_ACCOUNT_ERROR_UI=1 to run account error-feedback UI E2E")
	}
	issuer := strings.TrimRight(os.Getenv("GOAUTHY_E2E_URL"), "/")
	app := strings.TrimRight(os.Getenv("GOAUTHY_E2E_APP_URL"), "/")
	username, password := os.Getenv("GOAUTHY_E2E_BROWSER_USERNAME"), os.Getenv("GOAUTHY_E2E_BROWSER_PASSWORD")
	wantSubject := os.Getenv("GOAUTHY_E2E_BROWSER_SUBJECT")
	chromePath := os.Getenv("GOAUTHY_E2E_CHROME_BIN")
	if issuer == "" || app == "" || username == "" || password == "" || wantSubject == "" || chromePath == "" {
		t.Fatal("account error UI fixture configuration is incomplete")
	}
	issuerURL, issuerErr := url.Parse(issuer)
	appURL, appErr := url.Parse(app)
	if issuerErr != nil || appErr != nil || issuerURL.Scheme != "http" || appURL.Scheme != "http" ||
		(issuerURL.Hostname() != "localhost" && issuerURL.Hostname() != "127.0.0.1") ||
		(appURL.Hostname() != "localhost" && appURL.Hostname() != "127.0.0.1") {
		t.Fatal("account error UI requires loopback HTTP issuer and app origins")
	}

	root, cancelRoot := context.WithTimeout(context.Background(), 2*time.Minute)
	options := append([]chromedp.ExecAllocatorOption{}, chromedp.DefaultExecAllocatorOptions[:]...)
	options = append(options, chromedp.ExecPath(chromePath), chromedp.Headless, chromedp.NoFirstRun, chromedp.NoDefaultBrowserCheck)
	allocator, cancelAllocator := chromedp.NewExecAllocator(root, options...)
	browser, cancelBrowser := chromedp.NewContext(allocator)
	stage := "browser-start"
	defer func() {
		if t.Failed() {
			writeLoginJourneyFailureArtifact(browser, os.Getenv("GOAUTHY_E2E_ARTIFACT_DIR"), stage)
		}
		cancelBrowser()
		cancelAllocator()
		cancelRoot()
	}()
	// Keep Chrome allocation on the long-lived browser context; a short-lived
	// stage context here can cancel the process as soon as setup returns.
	if err := chromedp.Do(browser,
		chromedp.EmulateViewport(1280, 1000),
		testbrowser.Command(network.Enable, network.EnableParams{}),
		englishUILocale(issuer),
		testbrowser.Command(network.SetExtraHTTPHeaders, network.SetExtraHTTPHeadersParams{Headers: network.Headers{"Accept-Language": "en"}}),
	); err != nil {
		t.Fatal("start account error UI browser")
	}

	// Authenticate through the fixture app's native OIDC flow, then use the
	// ordinary account link on the issuer admin page (no cookie or fetch spoof).
	stage = "app-start"
	if err := runLoginJourney(browser, 15*time.Second,
		chromedp.Navigate(app+"/"),
		chromedp.WaitVisible(chromedp.CSS(`a[href="/login"]`)),
	); err != nil {
		t.Fatalf("app start: %v", err)
	}
	stage = "login-form"
	if err := runLoginJourney(browser, 15*time.Second,
		chromedp.Click(chromedp.CSS(`a[href="/login"]`)),
		chromedp.WaitVisible(chromedp.CSS(`input[name="username"]`)),
		chromedp.WaitVisible(chromedp.CSS(`input[name="password"]`)),
		chromedp.WaitVisible(chromedp.CSS(`#login-client-context`)),
		chromedp.WaitVisible(chromedp.CSS(`#login-submit`)),
		chromedp.Poll[chromedp.Void](`document.readyState === 'complete' && !!globalThis.GoAuthyI18n`),
	); err != nil {
		t.Fatalf("login form: %v", err)
	}
	stage = "native-oidc-submit"
	if err := runLoginJourney(browser, 15*time.Second,
		chromedp.SetValue(chromedp.CSS(`input[name="username"]`), username),
		chromedp.SetValue(chromedp.CSS(`input[name="password"]`), password),
		chromedp.ScrollIntoView(chromedp.CSS(`#login-submit`)),
		chromedp.Click(chromedp.CSS(`#login-submit`)),
	); err != nil {
		t.Fatalf("native OIDC submit: %v", err)
	}
	stage = "native-oidc-return"
	if err := runLoginJourney(browser, 20*time.Second,
		chromedp.WaitVisible(chromedp.CSS(`#account-subject`)),
	); err != nil {
		t.Fatalf("native OIDC app login: %v", err)
	}
	stage = "verify-native-oidc-subject"
	var subject string
	if err := runLoginJourney(browser, 10*time.Second, testbrowser.Save(&subject, chromedp.Text(chromedp.CSS(`#account-subject`)))); err != nil || subject != wantSubject {
		t.Fatalf("native OIDC app subject=%q, want configured synthetic subject", subject)
	}
	stage = "admin-dashboard-visible-login"
	if err := openAdminDashboardThroughVisibleLogin(browser, issuer); err != nil {
		t.Fatalf("open issuer admin dashboard through visible login: %v", err)
	}
	stage = "open-account-through-normal-link"
	if err := runLoginJourney(browser, 15*time.Second,
		chromedp.WaitVisible(chromedp.CSS(`a[href="/account"]`)),
		chromedp.Click(chromedp.CSS(`a[href="/account"]`)),
		chromedp.WaitVisible(chromedp.CSS(`#profile`)),
		chromedp.WaitVisible(chromedp.CSS(`#profile-name`)),
	); err != nil {
		t.Fatalf("open account through normal issuer link: %v", err)
	}
	var initialProfileName, initialProfileContent string
	stage = "verify-loaded-profile"
	if err := runLoginJourney(browser, 10*time.Second, testbrowser.Save(&initialProfileName, chromedp.Text(chromedp.CSS(`#profile-name`))), testbrowser.Save(&initialProfileContent, chromedp.Text(chromedp.CSS(`#profile-content`)))); err != nil || strings.TrimSpace(initialProfileName) == "" || !strings.Contains(initialProfileContent, initialProfileName) {
		t.Fatalf("account profile heading/content not loaded: heading-empty=%t", strings.TrimSpace(initialProfileName) == "")
	}

	assertErrorFeedback := func(id, wantTitle string) {
		t.Helper()
		var role, live, iconHidden, title, detail string
		var bold bool
		selector := "#" + id
		stage = "read-feedback-" + id
		if err := runLoginJourney(browser, 10*time.Second, testbrowser.Attribute(chromedp.CSS(selector), "role", &role), testbrowser.Attribute(chromedp.CSS(selector), "aria-live", &live), testbrowser.Attribute(chromedp.CSS(selector+" .status-icon"), "aria-hidden", &iconHidden), testbrowser.Save(&title, chromedp.Text(chromedp.CSS(selector+" strong"))), testbrowser.Save(&detail, chromedp.Text(chromedp.CSS(selector+" .status-detail"))), testbrowser.Evaluate(`(() => { const e = document.querySelector('`+selector+` strong'); return !!e && parseInt(getComputedStyle(e).fontWeight, 10) >= 600; })()`, &bold)); err != nil {
			t.Fatalf("read %s error feedback: %v", id, err)
		}
		if role != "alert" || live != "assertive" || iconHidden != "true" || title != wantTitle || detail == "" || !bold {
			t.Fatalf("%s feedback role=%q live=%q icon-hidden=%q title=%q detail-empty=%t bold=%t", id, role, live, iconHidden, title, detail == "", bold)
		}
	}

	const badCurrent = "deliberately-wrong-current-password"
	const candidate = "Account-Error-Candidate-2B"
	stage = "submit-password-mismatch"
	if err := runLoginJourney(browser, 20*time.Second,
		chromedp.WaitVisible(chromedp.CSS(`#password-form`)),
		chromedp.ScrollIntoView(chromedp.CSS(`#password-form button[type="submit"]`)),
		chromedp.SetValue(chromedp.CSS(`#password-current`), badCurrent),
		chromedp.SetValue(chromedp.CSS(`#password-new`), candidate),
		chromedp.SetValue(chromedp.CSS(`#password-confirm`), candidate),
		chromedp.Click(chromedp.CSS(`#password-form button[type="submit"]`)),
		chromedp.Poll[chromedp.Void](`document.querySelector('#password-status')?.getAttribute('role') === 'alert'`),
	); err != nil {
		t.Fatalf("submit password mismatch: %v", err)
	}
	assertErrorFeedback("password-status", "Please check this message.")
	var currentValue, newValue, confirmValue, profileText, profileNameAfter string
	stage = "verify-password-form-preserved"
	if err := runLoginJourney(browser, 10*time.Second, testbrowser.Save(&currentValue, chromedp.Value(chromedp.CSS(`#password-current`))), testbrowser.Save(&newValue, chromedp.Value(chromedp.CSS(`#password-new`))), testbrowser.Save(&confirmValue, chromedp.Value(chromedp.CSS(`#password-confirm`))), testbrowser.Save(&profileText, chromedp.Text(chromedp.CSS(`#profile-content`))), testbrowser.Save(&profileNameAfter, chromedp.Text(chromedp.CSS(`#profile-name`)))); err != nil || currentValue != badCurrent || newValue != candidate || confirmValue != candidate || profileText != initialProfileContent || profileNameAfter != initialProfileName {
		t.Fatal("rejected password change cleared form values or changed the loaded profile")
	}

	// This controlled CDP response exercises only the browser's profile-load
	// error rendering; it is not evidence of a real backend failure.
	fulfilled := make(chan error, 1)
	chromedp.Listen(browser, func(event any) {
		paused, ok := event.(*fetch.EventRequestPaused)
		if !ok {
			return
		}
		requestURL, err := url.Parse(paused.Request.URL)
		if err != nil || requestURL.Scheme != issuerURL.Scheme || requestURL.Host != issuerURL.Host || requestURL.Path != "/account/data" || requestURL.RawQuery != "" {
			go func() {
				_ = chromedp.Do(browser, testbrowser.Command(fetch.ContinueRequest, fetch.ContinueRequestParams{RequestID: paused.RequestID}))
			}()
			return
		}
		go func() {
			err := chromedp.Do(browser, testbrowser.Command(fetch.FulfillRequest, fetch.FulfillRequestParams{Body: []byte(`{"error":"controlled UI fixture failure"}`), ResponseHeaders: []*fetch.HeaderEntry{{Name: "Content-Type", Value: "application/json"}}, RequestID: paused.RequestID, ResponseCode: 503}))
			select {
			case fulfilled <- err:
			default:
			}
		}()
	})
	pattern := issuerURL.Scheme + "://" + issuerURL.Host + "/account/data"
	stage = "controlled-profile-503-reload"
	if err := runLoginJourney(browser, 20*time.Second,
		testbrowser.Command(fetch.Enable, fetch.EnableParams{Patterns: []*fetch.RequestPattern{{URLPattern: pattern, RequestStage: fetch.RequestStageRequest}}}),
		chromedp.Reload(),
		chromedp.Poll[chromedp.Void](`document.querySelector('#profile-status')?.getAttribute('role') === 'alert'`),
	); err != nil {
		t.Fatalf("reload account with controlled profile 503: %v", err)
	}
	select {
	case err := <-fulfilled:
		if err != nil {
			t.Fatalf("fulfill controlled /account/data 503: %v", err)
		}
	case <-time.After(5 * time.Second):
		stage = "controlled-profile-503-intercept"
		t.Fatal("exact /account/data request was not intercepted")
	}
	assertErrorFeedback("profile-status", "Your account could not be loaded.")
	var profileAfterFailure string
	var passwordSectionHidden bool
	stage = "verify-profile-load-failure-cleared-data"
	if err := runLoginJourney(browser, 10*time.Second, testbrowser.Save(&profileAfterFailure, chromedp.Text(chromedp.CSS(`#profile-content`))), testbrowser.Evaluate(`document.querySelector('#password-section')?.hidden === true`, &passwordSectionHidden), testbrowser.Command(fetch.Disable, cdp.Empty{})); err != nil || strings.TrimSpace(profileAfterFailure) != "" || !passwordSectionHidden {
		t.Fatal("profile-load failure left stale profile data or password controls visible")
	}
}
