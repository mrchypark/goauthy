package browser

import (
	"github.com/mrchypark/goauthy/internal/testbrowser"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

// English assertions must not depend on the host browser's preferred language.
func englishUILocale(base string) chromedp.Action[chromedp.Void] {
	return testbrowser.Command(network.SetCookie, network.SetCookieParams{Path: "/", URL: base, Name: "goauthy_ui_locale", Value: "en"})
}
