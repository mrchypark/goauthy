package login

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/chromedp"
	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/testbrowser"
	"github.com/mrchypark/goauthy/internal/ui"
)

func TestProviderButtonsBrowser(t *testing.T) {
	providers := []UpstreamProvider{
		{ID: "google", Name: "Google", LogoURL: ui.ProviderLogoURL("", "google"), CallbackURI: "https://issuer.example/upstream/google/callback"},
		{ID: "vkid", Name: "VK ID", LogoURL: ui.ProviderLogoURL("", "vkid"), CallbackURI: "https://issuer.example/upstream/vkid/callback"},
		{ID: "github", Name: "GitHub", LogoURL: ui.ProviderLogoURL("", "github"), CallbackURI: "https://issuer.example/upstream/github/callback"},
		{ID: "apple", Name: "Apple", LogoURL: ui.ProviderLogoURL("", "apple"), CallbackURI: "https://issuer.example/upstream/apple/callback"},
		{ID: "unknown", Name: "Independent Provider", CallbackURI: "https://issuer.example/upstream/unknown/callback"},
		{ID: "long", Name: "A provider with a deliberately long sign-in name for narrow screens", CallbackURI: "https://issuer.example/upstream/long/callback"},
	}

	for _, tc := range []struct {
		name      string
		providers []UpstreamProvider
	}{
		{name: "two providers", providers: providers[:2]},
		{name: "Naver official N", providers: []UpstreamProvider{providers[0], {ID: "naver", Name: "Naver", LogoURL: ui.ProviderLogoURL("", "naver"), CallbackURI: "https://issuer.example/upstream/naver/callback"}}},
		{name: "six providers with long name", providers: providers},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := providerButtonsBrowserServer(t, tc.providers)
			defer server.Close()
			ctx := testbrowser.Start(t)

			for _, scheme := range []string{"light", "dark"} {
				for _, viewport := range []struct{ width, height int64 }{{1280, 900}, {390, 844}, {320, 640}} {
					providerButtonsNavigate(t, ctx, server.URL, scheme, viewport.width, viewport.height)
					providerButtonsAssertLayout(t, ctx, len(tc.providers), len(tc.providers) > 4)
				}
			}

			providerButtonsNavigate(t, ctx, server.URL, "light", 390, 844)
			providerButtonsAssertKeyboard(t, ctx, len(tc.providers) > 4)
			providerButtonsAssertInPlaceLocale(t, ctx, len(tc.providers))

			capturePrefix := ""
			if len(tc.providers) > 2 {
				capturePrefix = "six-providers-"
			}
			providerButtonsCapture(t, ctx, server.URL, capturePrefix)
		})
	}
}

func providerButtonsBrowserServer(t *testing.T, providers []UpstreamProvider) *httptest.Server {
	t.Helper()
	h := testHandler(t)
	h.SetUpstreamProviderCatalog(func(_ context.Context) ([]UpstreamProvider, error) { return providers, nil })
	mux := http.NewServeMux()
	mux.Handle("/account/login", h.AccountLoginHandler(false))
	mux.Handle("/auth/v1/theme/global.css", branding.GlobalCSSHandler())
	mux.Handle("/auth/v1/branding/{name}", branding.BrandAssetHandler())
	if err := ui.BindAssets(mux); err != nil {
		t.Fatal(err)
	}
	return httptest.NewServer(mux)
}

func providerButtonsNavigate(t *testing.T, ctx context.Context, baseURL, scheme string, width, height int64) {
	t.Helper()
	var luminance float64
	if err := chromedp.Do(ctx,
		testbrowser.Command(emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Features: []*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: scheme}}}),
		chromedp.EmulateViewport(width, height),
		chromedp.Navigate(baseURL+"/account/login"),
		chromedp.WaitVisible(`.provider-button`),
		chromedp.Poll[chromedp.Void](`document.readyState === 'complete' && !!globalThis.GoAuthyI18n`), testbrowser.Evaluate(`(() => {
			const rgb = getComputedStyle(document.body).backgroundColor.match(/\d+/g)?.map(Number);
			return rgb && rgb.length === 3 ? (rgb[0] * .2126 + rgb[1] * .7152 + rgb[2] * .0722) / 255 : -1;
		})()`, &luminance),
	); err != nil {
		t.Fatalf("navigate %s %dx%d: %v", scheme, width, height, err)
	}
	if (scheme == "light" && luminance < .65) || (scheme == "dark" && luminance > .25) {
		t.Fatalf("theme %s %dx%d background luminance=%0.3f", scheme, width, height, luminance)
	}
}

func providerButtonsAssertLayout(t *testing.T, ctx context.Context, total int, expectMore bool) {
	t.Helper()
	var state struct {
		Overflow      bool
		Visible       int
		Total         int
		MarksSized    bool
		MarksLoaded   bool
		CommonStyle   bool
		GroupCentered bool
		LabelsWrap    bool
		More          bool
	}
	if err := chromedp.Do(ctx, testbrowser.Evaluate(`(() => {
		const buttons = [...document.querySelectorAll('.provider-button')];
		const visible = buttons.filter(button => !button.closest('details') || button.closest('details').open);
		const marks = visible.map(button => button.querySelector('.provider-button__icon > :is(img,svg,.provider-button__monogram)'));
		const sized = visible.every((button, index) => {
			const icon = button.querySelector('.provider-button__icon');
			const mark = marks[index];
			if (!icon || !mark) return false;
			const iconBox = icon.getBoundingClientRect();
			const markBox = mark.getBoundingClientRect();
			const naver = button.dataset.providerBrand === 'naver';
			const vkid = button.dataset.providerBrand === 'vkid';
			const expectedWidth = vkid ? 37 : 18;
			const markWidth = naver ? 48 : expectedWidth;
			return Math.abs(iconBox.width - expectedWidth) < .1 && Math.abs(iconBox.height - 18) < .1 &&
				Math.abs(markBox.width - markWidth) < .1 && Math.abs(markBox.height - (naver ? 48 : 18)) < .1 &&
				(!naver || (Math.abs(markBox.left + markBox.width / 2 - iconBox.left - iconBox.width / 2) < 1 && Math.abs(markBox.top + markBox.height / 2 - iconBox.top - iconBox.height / 2) < 1));
		});
		return {
			overflow: document.documentElement.scrollWidth > innerWidth + 1,
			visible: visible.length,
			total: buttons.length,
			marksSized: sized,
			marksLoaded: marks.every(mark => mark && (mark.tagName !== 'IMG' || (mark.complete && mark.naturalWidth > 0 && mark.naturalHeight > 0))) &&
				visible.filter(button => button.dataset.providerBrand === 'apple').every(button => button.querySelector('.provider-button__icon > img')),
			commonStyle: visible.every(button => {
				const style = getComputedStyle(button);
				return style.minHeight === '40px' && style.fontSize === '14px' && style.lineHeight === '20px' && style.columnGap === '8px';
			}),
			groupCentered: visible.every(button => {
				const icon = button.querySelector('.provider-button__icon');
				const label = button.querySelector('.provider-button__label');
				const row = button.getBoundingClientRect();
				const iconBox = icon.getBoundingClientRect();
				const labelBox = label.getBoundingClientRect();
				return row.height >= 40 && Math.abs(((iconBox.left + labelBox.right) / 2) - (row.left + row.width / 2)) <= 1;
			}),
			labelsWrap: visible.every(button => {
				const label = button.querySelector('.provider-button__label');
				const style = getComputedStyle(label);
				return style.whiteSpace === 'normal' && style.overflowWrap === 'anywhere';
			}),
			more: !!document.querySelector('.provider-more')
		};
	})()`, &state)); err != nil {
		t.Fatal(err)
	}
	wantVisible := total
	if expectMore {
		wantVisible = 4
	}
	if state.Overflow || state.Total != total || state.Visible != wantVisible || !state.MarksSized || !state.MarksLoaded || !state.CommonStyle || !state.GroupCentered || !state.LabelsWrap || state.More != expectMore {
		t.Fatalf("provider layout=%+v total=%d expectMore=%v", state, total, expectMore)
	}
}

func providerButtonsAssertKeyboard(t *testing.T, ctx context.Context, expectMore bool) {
	t.Helper()
	if expectMore {
		var closed bool
		if err := chromedp.Do(ctx, testbrowser.Evaluate(`!document.querySelector('.provider-more').open`, &closed)); err != nil || !closed {
			t.Fatalf("provider disclosure closed=%v err=%v", closed, err)
		}
		if err := chromedp.Do(ctx, chromedp.Click(chromedp.CSS(`.provider-more > summary`)), chromedp.WaitVisible(`.provider-more[open] .provider-button`)); err != nil {
			t.Fatal(err)
		}
	}
	if err := chromedp.Do(ctx, chromedp.Click(chromedp.CSS(`input[name=username]`))); err != nil {
		t.Fatal(err)
	}
	var focused bool
	for range 10 {
		if err := chromedp.Do(ctx,
			testbrowser.Command(input.DispatchKeyEvent, input.DispatchKeyEventParams{Code: "Tab", Key: "Tab", Type: input.DispatchKeyEventTypeKeyDown}),
			testbrowser.Command(input.DispatchKeyEvent, input.DispatchKeyEventParams{Code: "Tab", Key: "Tab", Type: input.DispatchKeyEventTypeKeyUp}), testbrowser.Evaluate(`document.activeElement?.matches('.provider-button') && getComputedStyle(document.activeElement).outlineStyle !== 'none'`, &focused),
		); err != nil {
			t.Fatal(err)
		}
		if focused {
			break
		}
	}
	var reachable bool
	if err := chromedp.Do(ctx, testbrowser.Evaluate(`(() => {
		const buttons = [...document.querySelectorAll('.provider-button')];
		return buttons.length > 0 && buttons.every(button => button.tabIndex === 0 && button.hasAttribute('href'));
	})()`, &reachable)); err != nil || !focused || !reachable {
		t.Fatalf("provider keyboard focus=%v reachable=%v err=%v", focused, reachable, err)
	}
}

func providerButtonsAssertInPlaceLocale(t *testing.T, ctx context.Context, total int) {
	t.Helper()
	for _, tc := range []struct{ language, prefix string }{{"ko", "Google로 계속하기"}, {"en", "Continue with Google"}} {
		var valid bool
		if err := chromedp.Do(ctx, testbrowser.Evaluate(`(() => {
			const select = document.querySelector('[data-language-select]');
			select.value = '`+tc.language+`';
			select.dispatchEvent(new Event('change', {bubbles: true}));
			return document.documentElement.lang === '`+tc.language+`' &&
				 document.querySelector('.provider-button__label')?.textContent.trim() === '`+tc.prefix+`' &&
				 document.querySelectorAll('.provider-button__icon > :is(img,svg,.provider-button__monogram)').length === `+strconv.Itoa(total)+`;
		})()`, &valid)); err != nil || !valid {
			t.Fatalf("locale %s valid=%v err=%v", tc.language, valid, err)
		}
	}
}

func providerButtonsCapture(t *testing.T, ctx context.Context, baseURL, prefix string) {
	t.Helper()
	directory := os.Getenv("GOAUTHY_PROVIDER_CAPTURE_DIR")
	if directory == "" {
		return
	}
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, capture := range []struct {
		name          string
		scheme        string
		width, height int64
	}{
		{name: "desktop.png", scheme: "light", width: 1280, height: 900},
		{name: "mobile.png", scheme: "light", width: 390, height: 844},
		{name: "dark.png", scheme: "dark", width: 1280, height: 900},
	} {
		providerButtonsNavigate(t, ctx, baseURL, capture.scheme, capture.width, capture.height)
		var image []byte
		if err := chromedp.Do(ctx,
			chromedp.Evaluate[chromedp.Void](`(() => { const select = document.querySelector('[data-language-select]'); select.value = 'ko'; select.dispatchEvent(new Event('change', {bubbles:true})); })()`),
			chromedp.Poll[chromedp.Void](`document.querySelector('.provider-button__label').textContent.trim() === 'Google로 계속하기'`), testbrowser.Save(&image, chromedp.FullScreenshot(90))); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, prefix+capture.name), image, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
