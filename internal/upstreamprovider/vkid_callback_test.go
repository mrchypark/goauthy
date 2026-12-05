package upstreamprovider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type vkidCallbackExchanger struct {
	mu                                      sync.Mutex
	calls                                   int
	state, deviceID, callback, pkceVerifier string
}

func (e *vkidCallbackExchanger) ExchangeCode(ctx context.Context, providerID, callback, _, verifier string) (*TokenExchangeResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls++
	e.state, _ = ctx.Value(authorizationStateKey{}).(string)
	e.deviceID, _ = ctx.Value(vkidDeviceIDKey{}).(string)
	e.callback, e.pkceVerifier = callback, verifier
	return &TokenExchangeResult{Subject: &SubjectResult{ProviderID: providerID, Subject: "42"}}, nil
}

type vkidCallbackFixture struct {
	handler  *Handler
	exchange *vkidCallbackExchanger
	state    string
	cookies  []*http.Cookie
	serve    http.Handler
	local    *localHookRecorder
	link     *linkHookRecorder
	verifier *countingTokenVerifier
}

func newVKIDCallbackFixture(t *testing.T, mode string) *vkidCallbackFixture {
	t.Helper()
	f := &vkidCallbackFixture{exchange: &vkidCallbackExchanger{}, verifier: &countingTokenVerifier{}}
	cfg := presetConfig(catalogPreset(t, "vkid"))
	configs, store := map[string]Config{managedID: cfg}, newTestStore()
	allowed := map[string]bool{"https://local.example/callback": true}
	var err error
	start, req := httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/upstream/"+managedID+"/start?redirect_uri=https://local.example/callback", nil)
	var starter http.Handler
	switch mode {
	case "direct":
		f.handler, err = NewHandler(configs, store, f.exchange, f.verifier, DefaultCryptoProvider(), allowed)
	case "local":
		f.local = &localHookRecorder{session: testCanonicalTestToken, digest: testCanonicalTestDigest, interaction: DigestSHA256("interaction")}
		f.handler, err = NewLocalLoginHandler(configs, store, f.exchange, f.verifier, DefaultCryptoProvider(), allowed, f.local.hooks())
		req.URL.RawQuery += "&interaction=interaction"
	case "link":
		f.link = &linkHookRecorder{subject: "local-user", token: testCanonicalTestToken, digest: testCanonicalTestDigest, decision: LinkDecisionLinked}
		f.handler, err = NewLinkHandler(configs, store, f.exchange, f.verifier, DefaultCryptoProvider(), map[string]string{managedID: "https://local.example/callback"}, f.link.hooks())
		req = httptest.NewRequest(http.MethodPost, "/upstream/"+managedID+"/link", nil)
	default:
		t.Fatal("invalid callback mode")
	}
	if err != nil {
		t.Fatal(err)
	}
	f.handler.now = func() time.Time { return fixedNow }
	switch mode {
	case "direct":
		starter, f.serve = f.handler.StartHandler(), f.handler.CallbackHandler()
	case "local":
		starter, f.serve = f.handler.LocalStartHandler(), f.handler.LocalCallbackHandler()
	case "link":
		starter, f.serve = f.handler.LinkStartHandler(), f.handler.LinkCallbackHandler()
	}
	starter.ServeHTTP(start, req)
	location := start.Header().Get("Location")
	if mode == "link" {
		var body map[string]string
		if start.Code != http.StatusOK || json.Unmarshal(start.Body.Bytes(), &body) != nil {
			t.Fatalf("link start: %d %s", start.Code, start.Body.String())
		}
		location = body["authorization_url"]
	} else if start.Code != http.StatusFound {
		t.Fatalf("login start: %d %s", start.Code, start.Body.String())
	}
	u, err := url.Parse(location)
	if err != nil || u.Query().Get("state") == "" {
		t.Fatal("missing authorization state")
	}
	f.state = u.Query().Get("state")
	f.cookies = start.Result().Cookies()
	return f
}

func (f *vkidCallbackFixture) request(rawQuery string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/upstream/"+managedID+"/callback?"+rawQuery, nil)
	for _, cookie := range f.cookies {
		r.AddCookie(cookie)
	}
	return r
}

func TestVKIDCallbacksPropagateAndConsumeOnce(t *testing.T) {
	for _, mode := range []string{"direct", "local", "link"} {
		t.Run(mode, func(t *testing.T) {
			f := newVKIDCallbackFixture(t, mode)
			query := url.Values{"state": {f.state}, "code": {"code"}, "device_id": {"device+id/opaque="}, "redirect_uri": {"https://other.example/callback"}}.Encode()
			w := httptest.NewRecorder()
			f.serve.ServeHTTP(w, f.request(query))
			wantStatus := http.StatusNoContent
			if mode == "direct" {
				wantStatus = http.StatusOK
			}
			if w.Code != wantStatus || f.exchange.calls != 1 || f.exchange.state != f.state || f.exchange.deviceID != "device+id/opaque=" || f.exchange.callback != "https://local.example/callback" || f.exchange.pkceVerifier == "" || f.verifier.calls != 0 {
				t.Fatalf("callback status=%d exchange=%+v verifier=%d", w.Code, f.exchange, f.verifier.calls)
			}
			if (f.local != nil && (f.local.completed != 1 || f.local.gotOIDC != nil)) || (f.link != nil && f.link.linkCalls != 1) {
				t.Fatal("VK ID callback did not complete its local transition")
			}
			w = httptest.NewRecorder()
			f.serve.ServeHTTP(w, f.request(query))
			if w.Code != http.StatusBadRequest || f.exchange.calls != 1 {
				t.Fatal("VK ID callback replay exchanged twice")
			}
		})
	}
}

func TestVKIDCallbacksRejectMalformedParameters(t *testing.T) {
	for _, mode := range []string{"direct", "local", "link"} {
		for _, tc := range []struct {
			name   string
			mutate func(url.Values)
			suffix string
		}{
			{"missing_device", func(q url.Values) { q.Del("device_id") }, ""},
			{"empty_device", func(q url.Values) { q.Set("device_id", "") }, ""},
			{"oversize_device", func(q url.Values) { q.Set("device_id", strings.Repeat("x", 1025)) }, ""},
			{"invalid_device", func(q url.Values) { q.Set("device_id", "bad\nvalue") }, ""},
			{"duplicate_device", func(q url.Values) { q.Add("device_id", "second") }, ""},
			{"duplicate_state", func(q url.Values) { q.Add("state", "second") }, ""},
			{"duplicate_code", func(q url.Values) { q.Add("code", "second") }, ""},
			{"encoded_state_alias", func(url.Values) {}, "&%73tate=second"},
			{"encoded_device_alias", func(url.Values) {}, "&device%5fid=second"},
			{"malformed_escape", func(url.Values) {}, "&extra=%zz"},
			{"error_with_code", func(q url.Values) { q.Set("error", "access_denied") }, ""},
			{"empty_error_with_code", func(q url.Values) { q.Set("error", "") }, ""},
			{"denial_without_code", func(q url.Values) { q.Del("code"); q.Set("error", "access_denied") }, ""},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				f := newVKIDCallbackFixture(t, mode)
				query := url.Values{"state": {f.state}, "code": {"code"}, "device_id": {"device"}}
				tc.mutate(query)
				w := httptest.NewRecorder()
				f.serve.ServeHTTP(w, f.request(query.Encode()+tc.suffix))
				if w.Code != http.StatusBadRequest || f.exchange.calls != 0 || (f.local != nil && f.local.completed != 0) || (f.link != nil && f.link.linkCalls != 0) {
					t.Fatalf("malformed callback status=%d exchange=%d", w.Code, f.exchange.calls)
				}
			})
		}
	}
}

func TestVKIDCallbackRuntimeAndBrowserBinding(t *testing.T) {
	for _, mode := range []string{"direct", "local", "link"} {
		for _, invalid := range []string{"runtime", "state_cookie", "browser_session", "provider_route"} {
			t.Run(mode+"/"+invalid, func(t *testing.T) {
				f := newVKIDCallbackFixture(t, mode)
				query := url.Values{"state": {f.state}, "code": {"code"}, "device_id": {"device"}}.Encode()
				r := f.request(query)
				switch invalid {
				case "runtime":
					cfg := f.handler.configs[managedID]
					cfg.RuntimeVersion = "profile-v1/vkid/changed"
					f.handler.configs[managedID] = cfg
				case "state_cookie":
					r.Header.Del("Cookie")
				case "browser_session":
					if f.local != nil {
						f.local.currentToken = "wrong"
					} else if f.link != nil {
						f.link.subject = "other-user"
					} else {
						r.Header.Set("Cookie", stateCookieName+"="+f.state+"; "+browserCookieName+"=other-browser")
					}
				case "provider_route":
					r.URL.Path = "/upstream/DbCdEfGhIjKlMnOpQrStUvWx/callback"
				}
				w := httptest.NewRecorder()
				f.serve.ServeHTTP(w, r)
				if w.Code != http.StatusBadRequest || f.exchange.calls != 0 {
					t.Fatal("unbound VK ID callback reached exchange")
				}
			})
		}
	}
}

func TestVKIDConcurrentCallbackExchangesOnce(t *testing.T) {
	f := newVKIDCallbackFixture(t, "direct")
	query := url.Values{"state": {f.state}, "code": {"code"}, "device_id": {"device"}}.Encode()
	start, statuses := make(chan struct{}), make(chan int, 2)
	for range 2 {
		go func() {
			<-start
			w := httptest.NewRecorder()
			f.serve.ServeHTTP(w, f.request(query))
			statuses <- w.Code
		}()
	}
	close(start)
	first, second := <-statuses, <-statuses
	if f.exchange.calls != 1 || !((first == 200 && second == 400) || (first == 400 && second == 200)) {
		t.Fatalf("concurrent callback statuses=%d,%d calls=%d", first, second, f.exchange.calls)
	}
}
