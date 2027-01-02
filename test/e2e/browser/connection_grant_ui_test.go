package browser

import (
	"github.com/mrchypark/goauthy/internal/testbrowser"

	"encoding/json"
	"net/http"
	"os"
	"testing"

	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

func testConnectionGrantUI(t *testing.T, client *http.Client, primary string, cookie *http.Cookie, headers map[string]string, collection, connection, consumer string) {
	t.Helper()
	base := primary + "/auth/v1/account/connections/" + collection + "/" + connection
	ctx, cancel := newCollectionUIContext(t, cookie, primary)
	defer cancel()
	selector := func(name string) string { return `[data-` + name + `="` + connection + `"]` }
	js := func(name string) string {
		b, _ := json.Marshal(selector(name))
		return "document.querySelector(" + string(b) + ")"
	}
	if err := chromedp.Do(ctx,
		chromedp.Navigate(primary+"/account"), connectionUIReady(),
		chromedp.SetValue("#connections-collection", collection),
		chromedp.Evaluate[chromedp.Void](`document.querySelector('#connections-collection').dispatchEvent(new Event('change', {bubbles:true}))`),
		connectionUIReady(), chromedp.Click(selector("connection-grants")),
		chromedp.Poll[chromedp.Void](js("grant-review")+`?.disabled === false`),
		chromedp.Poll[chromedp.Void](js("grant-create")+`?.disabled === true && `+js("grant-review")+`?.checked === false`),
		chromedp.SetValue(selector("grant-consumer"), consumer),
		chromedp.SetValue(selector("grant-purpose"), "browser-consent"),
		chromedp.Evaluate[chromedp.Void](`(() => {const el=`+js("grant-expiry")+`;const date=new Date(Date.now()+3600000);date.setMinutes(date.getMinutes()-date.getTimezoneOffset());el.value=date.toISOString().slice(0,16);el.dispatchEvent(new Event('input',{bubbles:true}));})()`),
		chromedp.Click(selector("grant-review")),
		chromedp.Evaluate[chromedp.Void](js("grant-purpose")+`.dispatchEvent(new Event('input',{bubbles:true}))`),
		chromedp.Poll[chromedp.Void](js("grant-create")+`?.disabled === true && `+js("grant-review")+`?.checked === false`),
	); err != nil {
		t.Fatalf("open service access review: %v", err)
	}
	var before []map[string]any
	if err := json.Unmarshal(mustGrantList(t, client, base, headers), &before); err != nil || len(before) != 1 {
		t.Fatalf("review created implicit grant: count=%d err=%v", len(before), err)
	}
	if path := os.Getenv("GOAUTHY_E2E_GRANT_SCREENSHOT"); path != "" {
		var screenshot []byte
		if err := chromedp.Do(ctx, testbrowser.Save(&screenshot, chromedp.FullScreenshot(90))); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, screenshot, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := chromedp.Do(ctx,
		chromedp.Click(selector("grant-review")),
		chromedp.Poll[chromedp.Void](js("grant-create")+`?.disabled === false`),
		chromedp.Click(selector("grant-create")),
		chromedp.WaitVisible(`[data-grant-revoke]`),
	); err != nil {
		t.Fatalf("create service access consent: %v", err)
	}
	var grants []struct {
		ID       string `json:"id"`
		Consumer string `json:"consumer_client_id"`
		Purpose  string `json:"purpose"`
		Digest   string `json:"connector_digest"`
		Revoked  bool   `json:"revoked"`
	}
	if err := json.Unmarshal(mustGrantList(t, client, base, headers), &grants); err != nil {
		t.Fatal(err)
	}
	var id string
	for _, grant := range grants {
		if grant.Purpose == "browser-consent" && grant.Consumer == consumer && grant.Digest != "" && !grant.Revoked {
			id = grant.ID
		}
	}
	if id == "" || len(grants) != 2 {
		t.Fatal("browser consent not persisted as reviewed")
	}
	chromedp.Listen(ctx, func(ev interface{}) {
		if _, ok := ev.(*page.EventJavascriptDialogOpening); ok {
			go func() {
				_ = chromedp.Do(ctx, testbrowser.Command(page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: true}))
			}()
		}
	})
	revoke := `[data-grant-revoke="` + id + `"]`
	revokeJSON, _ := json.Marshal(revoke)
	if err := chromedp.Do(ctx, chromedp.Click(revoke),
		chromedp.Poll[chromedp.Void](`!document.querySelector(`+string(revokeJSON)+`) || document.querySelector(`+string(revokeJSON)+`).disabled`),
		chromedp.Poll[chromedp.Void](js("grant-status")+`?.textContent?.includes('revoked')`),
	); err != nil {
		t.Fatalf("revoke service access consent: %v", err)
	}
	if err := json.Unmarshal(mustGrantList(t, client, base, headers), &grants); err != nil {
		t.Fatal(err)
	}
	for _, grant := range grants {
		if grant.ID == id && grant.Revoked {
			return
		}
	}
	t.Fatal("browser revoke did not persist")
}
