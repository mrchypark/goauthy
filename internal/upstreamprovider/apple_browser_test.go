package upstreamprovider

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/chromedp/cdproto/security"
	"github.com/chromedp/chromedp"
	"github.com/mrchypark/goauthy/internal/testbrowser"
)

func TestAppleCrossSiteFormPostRestoresLaxCookiesInChrome(t *testing.T) {
	const id = "AbCdEfGhIjKlMnOpQrStUvWx"
	const path = "/upstream/" + id + "/callback"
	var postedWithoutCookie, restoredCookie atomic.Bool
	h := &Handler{configs: map[string]Config{id: presetConfig(catalogPreset(t, "apple"))}, linkCallbacks: map[string]string{}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/setup" {
			http.SetCookie(w, &http.Cookie{Name: "bound-state", Value: "browser-state", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
			_, _ = w.Write([]byte("ready"))
			return
		}
		if r.URL.Path == path && r.Method == http.MethodPost {
			_, err := r.Cookie("bound-state")
			postedWithoutCookie.Store(err == http.ErrNoCookie)
			h.bridgeAppleCallback(w, r)
			return
		}
		if r.URL.Path == path && r.Method == http.MethodGet {
			cookie, err := r.Cookie("bound-state")
			if err == nil && cookie.Value == r.URL.Query().Get("state") && r.URL.Query().Get("code") == "apple-code" {
				restoredCookie.Store(true)
				_, _ = w.Write([]byte(`<p id="cookies-restored">Restored</p>`))
				return
			}
		}
		http.Error(w, "unbound", http.StatusBadRequest)
	}))
	defer server.Close()
	h.linkCallbacks[id] = server.URL + path
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<form method="POST" action="%s"><input name="state" value="browser-state"><input name="code" value="apple-code"></form><script>document.forms[0].submit()</script>`, server.URL+path)
	}))
	defer idp.Close()
	// localhost and 127.0.0.1 are different sites. Both TLS endpoints and the
	// certificate exception belong exclusively to this disposable test browser.
	externalSite := strings.Replace(idp.URL, "127.0.0.1", "localhost", 1)
	ctx := testbrowser.Start(t)
	if err := chromedp.Do(ctx, testbrowser.Command(security.SetIgnoreCertificateErrors, security.SetIgnoreCertificateErrorsParams{Ignore: true}),
		chromedp.Navigate(server.URL+"/setup"),
		chromedp.Navigate(externalSite),
		chromedp.WaitVisible(chromedp.CSS("#cookies-restored")),
	); err != nil {
		t.Fatal(err)
	}
	if !postedWithoutCookie.Load() || !restoredCookie.Load() {
		t.Fatal("test did not prove cross-site POST exclusion and GET restoration")
	}
}
