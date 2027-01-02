package account

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/chromedp"
	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/testbrowser"
	"github.com/mrchypark/goauthy/internal/ui"
)

func TestAccountBrowserLayoutAndKeyboard(t *testing.T) {
	h, _, _, cookie, _ := testPasswordHandler(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/account", h.Dashboard)
	mux.HandleFunc("/account/", h.Dashboard)
	for path, body := range map[string]string{
		"auth-collections":  `[{"id":"drive","name":"Drive","auth_method":"oauth2","provider_ids":["google"],"enabled":true,"fields":[]}]`,
		"connections/drive": `[{"id":"connection12345678901234","state":"draft","metadata":{}}]`,
		"connections/drive/connection12345678901234/grants": `[]`,
		"connections/drive/connection12345678901234/oauth2": `{"connected":true,"state":"ready","version":1,"account_id":"example","provider_id":"google","scopes":["https://www.googleapis.com/auth/drive.file"]}`,
	} {
		mux.HandleFunc("GET /auth/v1/account/"+path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(body))
		})
	}
	mux.Handle("/auth/v1/branding/{name}", branding.BrandAssetHandler())
	if err := ui.BindAssets(mux); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.AddCookie(cookie)
		mux.ServeHTTP(w, r)
	}))
	defer server.Close()
	ctx := testbrowser.Start(t)
	for _, viewport := range []struct{ width, height int64 }{{1280, 800}, {390, 844}, {320, 640}} {
		var valid bool
		if err := chromedp.Do(ctx, chromedp.EmulateViewport(viewport.width, viewport.height), chromedp.Navigate(server.URL+"/account"), chromedp.WaitVisible(`#preferred-username`), testbrowser.Evaluate(`document.documentElement.scrollWidth <= innerWidth && !!document.querySelector('#username-form button[data-slot=button]') && getComputedStyle(document.querySelector('#username-form button')).backgroundColor !== 'rgba(0, 0, 0, 0)' && getComputedStyle(document.querySelector('[data-language-select]')).backgroundImage !== 'none'`, &valid)); err != nil || !valid {
			t.Fatalf("viewport %dx%d: valid=%v err=%v", viewport.width, viewport.height, valid, err)
		}
		var offset float64
		if err := chromedp.Do(ctx, testbrowser.Evaluate(`(() => {
            const center = selector => {
                const rect = document.querySelector(selector).getBoundingClientRect();
                return rect.top + rect.height / 2;
            };
            return Math.abs(center('[data-theme-cycle]') - center('[data-language-select]'));
        })()`, &offset)); err != nil || offset > 0.5 {
			t.Fatalf("viewport %dx%d: topbar center offset=%vpx err=%v", viewport.width, viewport.height, offset, err)
		}
		if err := chromedp.Do(ctx,
			chromedp.Click(`[data-connection-grants]:enabled`),
			chromedp.WaitVisible(`[data-grant-panel] .connection-key-settings`), testbrowser.Evaluate(`(() => {
				const row = document.querySelector('#connections-list > .connection-row');
				const bounds = row.getBoundingClientRect();
				const edit = row.querySelector('[data-connection-edit]').getBoundingClientRect();
				const remove = row.querySelector('[data-connection-delete]').getBoundingClientRect();
				return document.documentElement.scrollWidth <= innerWidth &&
					remove.left - edit.right <= 24 &&
					[...row.querySelectorAll(':scope > *, .ui-alert, .connection-key-settings')].every(child => {
						const rect = child.getBoundingClientRect();
						return rect.left - bounds.left >= 12 && bounds.right - rect.right >= 12;
					});
			})()`, &valid),
		); err != nil || !valid {
			t.Fatalf("viewport %dx%d: connection content lacks side padding or overflows: %v", viewport.width, viewport.height, err)
		}
	}
	var focused bool
	if err := chromedp.Do(ctx, chromedp.Navigate(server.URL+"/account"), testbrowser.Command(input.DispatchKeyEvent, input.DispatchKeyEventParams{Code: "Tab", Key: "Tab", Type: input.DispatchKeyEventTypeKeyDown}), testbrowser.Command(input.DispatchKeyEvent, input.DispatchKeyEventParams{Code: "Tab", Key: "Tab", Type: input.DispatchKeyEventTypeKeyUp}), testbrowser.Evaluate(`document.activeElement.matches('.skip-link') && getComputedStyle(document.activeElement).top !== '-100px'`, &focused)); err != nil || !focused {
		t.Fatalf("skip link focus=%v err=%v", focused, err)
	}
	var submitFocused bool
	if err := chromedp.Do(ctx, chromedp.Focus(`#preferred-username`), testbrowser.Command(input.DispatchKeyEvent, input.DispatchKeyEventParams{Code: "Tab", Key: "Tab", Type: input.DispatchKeyEventTypeKeyDown}), testbrowser.Command(input.DispatchKeyEvent, input.DispatchKeyEventParams{Code: "Tab", Key: "Tab", Type: input.DispatchKeyEventTypeKeyUp}), testbrowser.Evaluate(`document.activeElement.matches('#username-form button[type=submit]')`, &submitFocused)); err != nil || !submitFocused {
		t.Fatalf("username submit focus=%v err=%v", submitFocused, err)
	}
}
