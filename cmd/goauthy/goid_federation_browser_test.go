package main

import (
	"github.com/mrchypark/goauthy/internal/testbrowser"

	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
	exampleassets "github.com/mrchypark/goauthy/examples/goid-orbit/assets"
	"github.com/mrchypark/goauthy/internal/account"
	"github.com/mrchypark/goauthy/internal/apikey"
	"github.com/mrchypark/goauthy/internal/authcollection"
	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/claims"
	"github.com/mrchypark/goauthy/internal/credential"
	"github.com/mrchypark/goauthy/internal/device"
	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/login"
	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/rbac"
	sharedUI "github.com/mrchypark/goauthy/internal/ui"
	"github.com/mrchypark/goauthy/internal/upstreamprovider"
	"github.com/mrchypark/rhiza"
)

// These are two independent GoAuthy services. Only the transport trust is
// fixture-specific: the client trusts the test certificate, and a disposable
// Chrome profile pins that certificate's public key. No OAuth collaborator is mocked.
type goidService struct {
	productDataFile string
	clientID        string
	server          *httptest.Server
	issuer          string
	mux             *http.ServeMux
	db              *rhiza.DB
	keys            *apikey.Store
	keyring         *oidc.Keyring
	identities      *identity.Store
	sessions        *browser.Store
	login           *login.Handler
	oauth           *oauth.Server
	registry        *upstreamprovider.RegistryStore
	tokens, jwks    atomic.Int64
	pkce            atomic.Bool
}

func goidFixtureCertificate(t *testing.T) (tls.Certificate, *http.Client, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "GoAuthy GOID local fixture"}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(3 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	spki := sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
	return cert, &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}, base64.StdEncoding.EncodeToString(spki[:])
}

func newGOIDService(t *testing.T, cert tls.Certificate, host string) *goidService {
	t.Helper()
	mux := http.NewServeMux()
	server := httptest.NewUnstartedServer(peerIPMiddleware(mux, nil))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)
	issuer := strings.Replace(server.URL, "127.0.0.1", host, 1)
	db, keys := providerRegistryTestDB(t)
	keyring := providerRegistryTestKeyring(t)
	identities, err := identity.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := browser.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := upstreamprovider.NewRegistryStore(db, keyring)
	if err != nil {
		t.Fatal(err)
	}
	return &goidService{server: server, issuer: issuer, mux: mux, db: db, keys: keys, keyring: keyring, identities: identities, sessions: sessions, registry: registry}
}

func (s *goidService) mount(t *testing.T, clientID, secret, redirect string) {
	s.clientID = clientID
	t.Helper()
	if _, err := oidc.EnsureSigningKey(t.Context(), s.db, s.keyring, s.issuer, time.Now()); err != nil {
		t.Fatal(err)
	}
	var err error
	s.oauth, err = oauth.NewServerWithOIDC(t.Context(), s.db, bytes.Repeat([]byte{7}, 32), clientID, secret, redirect, nil, oauth.OIDCConfig{
		Issuer: s.issuer, PasswordUsers: s.identities, ValidateSubject: s.identities.ValidateSubject,
		LoadSigningKey: func(ctx context.Context) (oidc.SigningKey, error) {
			return oidc.LoadActiveSigningKey(ctx, s.db, s.keyring, s.issuer)
		},
		ResolveProfile: func(ctx context.Context, subject string) (oidc.ProfileClaims, error) {
			p, err := s.identities.ProfileClaimsBySubject(ctx, subject)
			return oidcProfileClaims(p, false), err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s.login, err = login.New(s.issuer, s.sessions, s.identities, s.oauth)
	if err != nil {
		t.Fatal(err)
	}
	themes, err := branding.NewThemeStore(s.db)
	if err != nil {
		t.Fatal(err)
	}
	logos, err := branding.NewClientLogoStore(s.db)
	if err != nil {
		t.Fatal(err)
	}
	themeHandler, err := branding.NewThemeHandler(themes, s.keys, nil, func(context.Context, string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	logoHandler, err := branding.NewClientLogoHandler(logos, s.keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.mux.HandleFunc("/auth/v1/branding/theme", themeHandler.GlobalTheme)
	s.mux.HandleFunc("/auth/v1/branding/theme/{timestamp}", themeHandler.GlobalTheme)
	s.mux.HandleFunc("/auth/v1/theme/{client_id}/{timestamp}", themeHandler.Theme)
	s.mux.HandleFunc("/auth/v1/branding/logo", logoHandler.GlobalLogo)
	s.mux.HandleFunc("/auth/v1/clients/{id}/logo", logoHandler.Logo)
	s.mux.Handle("/auth/v1/theme/global.css", branding.GlobalCSSHandler())
	s.mux.Handle("/auth/v1/branding/{name}", branding.BrandAssetHandler())
	if err := sharedUI.BindAssets(s.mux); err != nil {
		t.Fatal(err)
	}
	s.login.SetThemeURLResolver(themes.StylesheetURL)
	s.login.SetLoginBrandingResolver(func(ctx context.Context, id string) (login.LoginBranding, error) {
		b, err := themes.Brand(ctx, logos, id)
		if err != nil {
			return login.LoginBranding{}, err
		}
		theme, err := themes.GetFallback(ctx, id)
		out := login.LoginBranding{Name: b.Name, LogoURL: b.LogoURL}
		if theme.Login != nil {
			out.English = theme.Login.CopyFor("en")
			out.Korean = theme.Login.CopyFor("ko")
		}
		return out, err
	})
	ah, err := account.New(s.issuer, s.sessions, s.identities, credential.DefaultRules())
	if err != nil {
		t.Fatal(err)
	}
	roles := rbac.NewStore(s.db)
	ah.ConfigurePasskeyAdministrators(s.keys, roles.IsAdmin)
	permissions, err := rbac.NewHandler(roles, s.sessions, s.identities, s.issuer, clientID)
	if err != nil {
		t.Fatal(err)
	}
	if err := permissions.BindAuthCollections(authcollection.NewStore(s.db)); err != nil {
		t.Fatal(err)
	}
	if err := permissions.BindDeviceSessions(device.NewStore(s.db)); err != nil {
		t.Fatal(err)
	}
	attributes, err := claims.NewHandler(claims.NewStore(s.db), s.sessions, s.identities, s.issuer, clientID)
	if err != nil {
		t.Fatal(err)
	}
	s.mux.HandleFunc("GET /auth/v1/users/{subject}/attr/editable", attributes.EditableUserAttributes)
	s.mux.HandleFunc("GET /auth/v1/account/auth-collections", permissions.AccountAuthCollections)
	s.mux.HandleFunc("GET /auth/v1/account/devices", permissions.AccountDevices)
	s.mux.HandleFunc("GET /auth/v1/users/{subject}/self/delete", ah.SelfDelete)
	ah.SetBrandResolver(func(ctx context.Context) (branding.Brand, error) { return themes.Brand(ctx, logos, "") })
	s.mux.HandleFunc("GET /{$}", ah.Home)
	s.mux.HandleFunc("/account", ah.Dashboard)
	for _, path := range []string{"data", "app.js", "locale.js", "connections.js", "connection-grants.js", "devices.js", "account.css"} {
		s.mux.HandleFunc("/account/"+path, ah.Dashboard)
	}
	s.mux.Handle("/account/login", s.login.AccountLoginHandler(false))
	s.mux.HandleFunc("GET /oidc/authorize", s.login.Authorize)
	s.mux.HandleFunc("POST /auth/login", s.login.Login)
	s.mux.HandleFunc("/auth/profile", s.login.Profile)
	s.mux.Handle("GET /.well-known/openid-configuration", oidc.OpenIDDiscoveryHandler(s.issuer))
	s.mux.Handle("POST /oidc/token", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.tokens.Add(1)
		_ = r.ParseForm()
		if r.Form.Get("code_verifier") != "" {
			s.pkce.Store(true)
		}
		s.oauth.TokenHandler().ServeHTTP(w, r)
	}))
	s.mux.Handle("GET /oidc/jwks.json", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.jwks.Add(1)
		oidc.JWKSHandler(s.db, s.keyring, s.issuer).ServeHTTP(w, r)
	}))
	s.mux.Handle("GET /oidc/userinfo", s.oauth.UserInfoHandler())
	s.login.SetUpstreamProviderCatalog(func(ctx context.Context) ([]login.UpstreamProvider, error) {
		return loginProviderCatalog(ctx, s.registry, nil, nil, s.issuer)
	})
	api, err := upstreamprovider.NewRegistryHandler(s.registry, s.keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	mountProviderRegistryRoutes(s.mux, api)
}

func (s *goidService) brand(t *testing.T, name string, hue uint16) {
	t.Helper()
	theme := branding.DefaultTheme(branding.GlobalBrandID)
	theme.BrandName = name
	theme.Light.Action = []uint16{hue, 70, 27}
	theme.Light.Accent = []uint16{hue, 65, 40}
	theme.Light.Bg = []uint16{hue, 40, 97}
	theme.Light.BgHigh = []uint16{hue, 35, 94}
	theme.Light.Text = []uint16{hue, 20, 29}
	theme.Light.TextHigh = []uint16{hue, 35, 17}
	theme.Dark.Action = []uint16{hue, 65, 72}
	theme.Dark.Accent = []uint16{hue, 60, 70}
	description := "GOID 계정으로 ORBIT에 안전하게 로그인하세요."
	if name == "ORBIT" {
		description = "팀의 업무를 연결하는 ORBIT. GOID 계정으로 시작하세요."
	}
	theme.Login = &branding.LoginAppearance{Copy: map[string]branding.LoginCopy{"ko": {Title: name + " 로그인", Description: description}, "en": {Title: "Sign in to " + name, Description: description}}}
	store, err := branding.NewThemeStore(s.db)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PutGlobalAuthorized(t.Context(), theme, s.keys, nil); err != nil {
		t.Fatal(err)
	}
	clientTheme := theme
	clientTheme.ClientID = s.clientID
	if err := store.Put(t.Context(), clientTheme); err != nil {
		t.Fatal(err)
	}
	data := exampleassets.GOIDLogo
	if name == "ORBIT" {
		data = exampleassets.ORBITLogo
	}
	logoAssets, err := branding.ProcessRasterLogo(data, 64, false)
	if err != nil {
		t.Fatal(err)
	}
	logos, err := branding.NewClientLogoStore(s.db)
	if err != nil {
		t.Fatal(err)
	}
	if err := logos.ReplaceGlobalAuthorized(t.Context(), logoAssets, s.keys, nil); err != nil {
		t.Fatal(err)
	}

}

// Log only the stage and timing. OAuth URLs and errors can contain credentials.
type federationTransport struct {
	http.RoundTripper
	t *testing.T
}

func (f federationTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	start := time.Now()
	resp, err := f.RoundTripper.RoundTrip(r)
	if r.URL.Path == "/oidc/token" || r.URL.Path == "/oidc/jwks.json" {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		f.t.Logf("federation %s status=%d elapsed=%s timeout=%t", r.URL.Path, status, time.Since(start), errors.Is(err, context.DeadlineExceeded) || errors.Is(r.Context().Err(), context.DeadlineExceeded))
	}
	return resp, err
}

func TestGOIDFederationBrowser(t *testing.T) {
	cert, client, pin := goidFixtureCertificate(t)
	goid := newGOIDService(t, cert, "localhost")
	orbit := newGOIDService(t, cert, "127.0.0.1")
	const pid = "GOIDoidcProvider12345678"
	const secret = "goid-orbit-disposable-fixture-secret"
	callback := orbit.issuer + "/upstream/" + pid + "/callback"
	goid.mount(t, "ORBIT", secret, callback)
	orbit.mount(t, "ORBIT", "orbit-disposable-bootstrap-secret", orbit.issuer+"/app/callback")
	mountORBITProduct(t, orbit, client)
	for _, query := range []string{"", "?code=unbound&state=unknown", "?code=one&code=two&state=unknown", "?error=access_denied&state=unknown"} {
		response, err := client.Get(orbit.issuer + "/app/callback" + query)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid product callback %q status=%d", query, response.StatusCode)
		}
	}
	if orbit.tokens.Load() != 0 {
		t.Fatal("unbound product callback attempted token exchange")
	}

	goid.brand(t, "GOID", 265)
	orbit.brand(t, "ORBIT", 174)
	phc, err := credential.Hash([]byte("GoidDemoPass123!"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := goid.identities.BootstrapUser(t.Context(), "goid-demo-alice", "alice@goid.example.test", phc); err != nil {
		t.Fatal(err)
	}
	seedProfile(t, goid.db, "goid-demo-alice", "alice@goid.example.test")
	jwks := goid.issuer + "/oidc/jwks.json"
	request := upstreamprovider.ProviderRequest{Name: "GOID", Typ: upstreamprovider.AuthProviderTypeOIDC, Enabled: true, Issuer: goid.issuer, AuthorizationEndpoint: goid.issuer + "/oidc/authorize", TokenEndpoint: goid.issuer + "/oidc/token", UserinfoEndpoint: goid.issuer + "/oidc/userinfo", JWKS: &jwks, ClientID: "ORBIT", ClientSecret: strptr(secret), Scope: "openid email profile", UsePKCE: true, ClientSecretBasic: true, AutoOnboarding: true}
	if _, err := orbit.registry.CreateAuthorized(t.Context(), pid, "goid-fixture-provider", request, orbit.keys, nil); err != nil {
		t.Fatal(err)
	}
	cfg, clear, err := orbit.registry.RuntimeConfig(t.Context(), pid)
	if err != nil {
		t.Fatal(err)
	}
	configs := map[string]upstreamprovider.Config{pid: cfg}
	upstreamClient := *client
	upstreamClient.Transport = federationTransport{client.Transport, t}
	exchanger, err := upstreamprovider.NewOAuth2TokenExchanger(configs, map[string]string{pid: *clear}, &upstreamClient)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := upstreamprovider.NewJWKSVerifier(configs, &upstreamClient)
	if err != nil {
		t.Fatal(err)
	}
	transactions, err := upstreamprovider.NewRhizaStore(orbit.db, orbit.keyring)
	if err != nil {
		t.Fatal(err)
	}
	hooks := upstreamprovider.LocalLoginHooks{Prepare: orbit.login.PrepareExternalAuthentication, AuthenticationPrompt: orbit.login.ExternalAuthenticationPrompt, Current: orbit.login.CurrentExternalInitSession, ResolveVerified: (&FederatedIdentityResolver{IdentityStore: orbit.identities}).resolveVerified, Complete: func(w http.ResponseWriter, r *http.Request, token, interaction, subject string, upstream *upstreamprovider.OIDCSession) {
		binding := &browser.UpstreamSessionBinding{Issuer: upstream.Issuer, ClientID: upstream.ClientID, Subject: upstream.Subject, SessionID: upstream.SessionID, AuthenticationTime: upstream.AuthenticationTime}
		orbit.login.CompleteUpstreamAuthentication(w, r, token, interaction, subject, binding)
	}}
	handler, err := upstreamprovider.NewLocalLoginHandler(configs, transactions, exchanger, verifier, nil, map[string]bool{callback: true}, hooks)
	if err != nil {
		t.Fatal(err)
	}
	orbit.mux.Handle("GET /upstream/{providerID}/start", handler.LocalStartHandler())
	orbit.mux.Handle("GET /upstream/{providerID}/callback", handler.LocalCallbackHandler())

	artifact := os.Getenv("GOAUTHY_GOID_CAPTURE_DIR")
	if artifact != "" {
		if err := os.MkdirAll(artifact, 0755); err != nil {
			t.Fatal(err)
		}
	}
	browserLifetime := 3 * time.Minute
	if os.Getenv("GOAUTHY_GOID_PREVIEW") == "1" {
		browserLifetime = 2 * time.Hour
	}
	lifetime, stop := context.WithTimeout(t.Context(), browserLifetime)
	defer stop()
	chrome := os.Getenv("GOAUTHY_E2E_CHROME_BIN")
	if chrome == "" {
		for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium"} {
			if path, err := exec.LookPath(name); err == nil {
				chrome = path
				break
			}
		}
	}
	if chrome == "" {
		chrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	}
	if _, err := os.Stat(chrome); err != nil {
		t.Fatal("Chrome is required; set GOAUTHY_E2E_CHROME_BIN")
	}
	opts := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.ExecPath(chrome), chromedp.Flag("ignore-certificate-errors-spki-list", pin), chromedp.Flag("lang", "ko-KR"))
	if os.Getenv("GOAUTHY_GOID_VISIBLE") == "1" {
		opts = append(opts, chromedp.Flag("headless", false))
	}
	alloc, cancelAlloc := chromedp.NewExecAllocator(lifetime, opts...)
	defer cancelAlloc()
	ctx, cancelBrowser := chromedp.NewContext(alloc)
	defer cancelBrowser()
	if err := chromedp.Do(ctx); err != nil {
		t.Fatal(err)
	}
	capture := func(name string) chromedp.Action[chromedp.Void] {
		return chromedp.Func(func(ctx context.Context, _ *chromedp.Target) error {
			if artifact == "" {
				return nil
			}
			var png []byte
			if err := chromedp.Do(ctx, testbrowser.Save(&png, chromedp.FullScreenshot(90))); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(artifact, name+".png"), png, 0644)
		})
	}
	run := func(actions ...chromedp.Action[chromedp.Void]) error {
		step, stop := context.WithTimeout(ctx, 60*time.Second)
		defer stop()
		return chromedp.Do(step, actions...)
	}
	clickStable := func(selector string) chromedp.Action[chromedp.Void] {
		return chromedp.Func(func(ctx context.Context, _ *chromedp.Target) error {
			var lastErr error
			for attempt := 0; attempt < 5; attempt++ {
				if err := chromedp.Do(ctx, chromedp.WaitVisible(chromedp.CSS(selector))); err != nil {
					lastErr = err
				} else if err := chromedp.Do(ctx, chromedp.Click(chromedp.CSS(selector))); err == nil {
					return nil
				} else {
					lastErr = err
					if !strings.Contains(err.Error(), "Could not find node with given id") {
						return err
					}
				}
				timer := time.NewTimer(100 * time.Millisecond)
				select {
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				case <-timer.C:
				}
			}
			return lastErr
		})
	}
	var current, accountData string
	currentPath := func() string {
		u, err := url.Parse(current)
		if err != nil {
			return "<invalid>"
		}
		return u.EscapedPath()
	}
	err = run(testbrowser.Command(emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{Features: []*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: "light"}}}), chromedp.EmulateViewport(1280, 900), chromedp.Navigate(goid.issuer+"/"), chromedp.WaitVisible(chromedp.CSS("#login-management-context")), capture("00-goauthy-management"), chromedp.Navigate(orbit.issuer+"/app/projects"), chromedp.WaitVisible(chromedp.CSS("#orbit-product-login")), capture("00-orbit-product"), clickStable("#orbit-product-login"), chromedp.WaitVisible(chromedp.CSS("a[href*='/upstream/']")), capture("01-orbit-login"), chromedp.Click(chromedp.CSS("a[href*='/upstream/']")), chromedp.WaitNotPresent(chromedp.CSS("a[href*='/upstream/']")), chromedp.WaitVisible(chromedp.CSS("input[name=username]")), testbrowser.Save(&current, chromedp.Location()), capture("02-goid-login"))
	if err != nil {
		_ = chromedp.Do(ctx, testbrowser.Save(&current, chromedp.Location()), capture("failure"))
		t.Fatalf("GOID navigation: %v path=%s goid tokens=%d jwks=%d orbit tokens=%d", err, currentPath(), goid.tokens.Load(), goid.jwks.Load(), orbit.tokens.Load())
	}
	authorizeURL, err := url.Parse(current)
	if err != nil || authorizeURL.Query().Get("code_challenge_method") != "S256" || authorizeURL.Query().Get("code_challenge") == "" {
		t.Fatal("GOID authorization request did not use S256 PKCE")
	}
	if !strings.HasPrefix(current, goid.issuer+"/") {
		t.Fatalf("not on GOID: %s", currentPath())
	}
	err = run(chromedp.SendKeys(chromedp.CSS("input[name=username]"), "alice@goid.example.test"), chromedp.SendKeys(chromedp.CSS("input[name=password]"), "GoidDemoPass123!"), chromedp.Click(chromedp.CSS("button[type=submit]")), chromedp.WaitVisible(chromedp.CSS("#orbit-workspace")), testbrowser.Save(&current, chromedp.Location()), testbrowser.Save(&accountData, chromedp.Text(chromedp.CSS("#orbit-account"))))
	if err != nil {
		_ = chromedp.Do(ctx, testbrowser.Save(&current, chromedp.Location()), capture("failure"))
		t.Fatalf("login failed: %v path=%s goid tokens=%d jwks=%d orbit tokens=%d", err, currentPath(), goid.tokens.Load(), goid.jwks.Load(), orbit.tokens.Load())
	}
	if current != orbit.issuer+"/app/projects" {
		t.Fatalf("not back on ORBIT: %s", currentPath())
	}
	if !strings.Contains(accountData, "alice@goid.example.test") {
		t.Fatalf("account data missing GOID identity: %s", accountData)
	}

	submitProductForm := func(selector string) error {
		step, stop := context.WithTimeout(ctx, 60*time.Second)
		defer stop()
		response, err := chromedp.RunResponse(step, chromedp.Click(chromedp.CSS(selector)))
		if err != nil {
			return err
		}
		if response.Status != http.StatusOK {
			return fmt.Errorf("product form status=%d", response.Status)
		}
		return nil
	}
	var doneBefore, doneAfter int
	if err := run(testbrowser.Evaluate(`document.querySelectorAll('[data-orbit-task-completed="true"]').length`, &doneBefore), chromedp.SendKeys(chromedp.CSS("#orbit-task-title"), "GOID 연동 작업")); err != nil {
		t.Fatal(err)
	}
	if err := submitProductForm("#orbit-task-create"); err != nil {
		t.Fatalf("create product task: %v", err)
	}
	if err := run(chromedp.WaitVisible(chromedp.CSS("#orbit-workspace")), testbrowser.Save(&accountData, chromedp.Text(chromedp.CSS("#orbit-workspace")))); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(accountData, "GOID 연동 작업") {
		t.Fatal("product did not show created task")
	}
	if err := submitProductForm("[data-orbit-task-toggle]"); err != nil {
		t.Fatalf("complete product task: %v", err)
	}
	if err := run(chromedp.WaitVisible(chromedp.CSS("#orbit-workspace")), testbrowser.Evaluate(`document.querySelectorAll('[data-orbit-task-completed="true"]').length`, &doneAfter), chromedp.Navigate(orbit.issuer+"/app/projects"), chromedp.WaitVisible(chromedp.CSS("#orbit-workspace")), testbrowser.Save(&accountData, chromedp.Text(chromedp.CSS("#orbit-workspace"))), capture("03-orbit-authenticated")); err != nil {
		t.Fatal(err)
	}
	if doneAfter != doneBefore+1 {
		t.Fatal("product did not complete the task")
	}
	if !strings.Contains(accountData, "GOID 연동 작업") {
		t.Fatal("ORBIT task did not survive page reload")
	}
	persisted, err := os.ReadFile(orbit.productDataFile)
	if err != nil || !strings.Contains(string(persisted), "GOID 연동 작업") {
		t.Fatalf("ORBIT task did not persist: %v", err)
	}
	if goid.tokens.Load() != 1 || goid.jwks.Load() == 0 || !goid.pkce.Load() {
		t.Fatalf("real token exchange not proved: token=%d jwks=%d pkce=%t", goid.tokens.Load(), goid.jwks.Load(), goid.pkce.Load())
	}
	if orbit.tokens.Load() != 1 || orbit.jwks.Load() == 0 || !orbit.pkce.Load() {
		t.Fatalf("product did not exchange and verify its own OIDC login: token=%d jwks=%d pkce=%t", orbit.tokens.Load(), orbit.jwks.Load(), orbit.pkce.Load())
	}
	// A GoAuthy SSO cookie is not a product login. Removing only the product
	// cookie must show its sign-in entry, and SSO must then return to the product.
	if err := run(testbrowser.Command(network.DeleteCookies, network.DeleteCookiesParams{URL: orbit.issuer + "/app/projects", Name: orbitProductSessionCookie}), chromedp.Navigate(orbit.issuer+"/app/projects"), chromedp.WaitVisible(chromedp.CSS("#orbit-product-login")), chromedp.Click(chromedp.CSS("#orbit-product-login")), chromedp.WaitVisible(chromedp.CSS("#orbit-workspace")), testbrowser.Save(&current, chromedp.Location())); err != nil {
		t.Fatal(err)
	}
	if current != orbit.issuer+"/app/projects" || goid.tokens.Load() != 1 || orbit.tokens.Load() != 2 {
		t.Fatalf("SSO did not return to product: path=%s goid tokens=%d orbit tokens=%d", currentPath(), goid.tokens.Load(), orbit.tokens.Load())
	}
	rows, err := orbit.db.Query(t.Context(), rhiza.QueryRequest{SQL: `SELECT local_subject FROM identity_external_links WHERE provider_id=?`, Args: []any{pid}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(rows.Rows) != 1 {
		t.Fatalf("external link missing: %v %#v", err, rows)
	}
	t.Logf("real OIDC login passed: separate stores, GOID password, S256 PKCE, token endpoint, signed ID token/JWKS, ORBIT broker session, linked account, independent product session and original product destination")
	if os.Getenv("GOAUTHY_GOID_PREVIEW") == "1" {
		fmt.Printf("GOID_URL=%s\nORBIT_URL=%s\n", goid.issuer, orbit.issuer+"/app/projects")
		<-time.After(2 * time.Hour)
	}
}

func strptr(s string) *string { return &s }
