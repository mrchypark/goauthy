package logincollection

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/mrchypark/goauthy/internal/upstreamprovider"
)

type memoryTransactionStore struct {
	mu   sync.Mutex
	txs  map[string]upstreamprovider.Transaction
	used map[string]bool
}

func (s *memoryTransactionStore) Save(_ context.Context, tx upstreamprovider.Transaction) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.txs == nil {
		s.txs, s.used = map[string]upstreamprovider.Transaction{}, map[string]bool{}
	}
	if _, exists := s.txs[tx.StateDigest]; exists {
		return errors.New("duplicate transaction")
	}
	s.txs[tx.StateDigest] = tx
	return nil
}

func (s *memoryTransactionStore) Consume(_ context.Context, stateDigest, binding, providerID string, now time.Time) (upstreamprovider.Transaction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, ok := s.txs[stateDigest]
	if !ok || s.used[stateDigest] || tx.BrowserBindingDigest != binding || tx.ProviderID != providerID || !now.Before(tx.ExpiresAt) {
		return upstreamprovider.Transaction{}, upstreamprovider.ErrTransactionNotFound
	}
	s.used[stateDigest] = true
	return tx, nil
}

type testOIDCSource struct {
	provider OIDCProviderConfig
}

func (s testOIDCSource) ListProviders(context.Context) ([]ProviderInfo, error) {
	return []ProviderInfo{s.provider.Info}, nil
}

func (s testOIDCSource) ResolveProvider(_ context.Context, id string) (OIDCProviderConfig, error) {
	if id != s.provider.Info.ID {
		return OIDCProviderConfig{}, errors.New("not found")
	}
	return s.provider, nil
}

type testExchanger struct{ token string }

func (e testExchanger) ExchangeCode(context.Context, string, string, string, string) (*upstreamprovider.TokenExchangeResult, error) {
	return &upstreamprovider.TokenExchangeResult{IDToken: e.token}, nil
}

type testVerifier struct{ now time.Time }

func (v testVerifier) VerifyIDToken(_ context.Context, raw, issuer, audience string) (*upstreamprovider.IDTokenClaims, error) {
	email, verified := "oidc-user@example.test", true
	given, family := "OIDC", "User"
	return &upstreamprovider.IDTokenClaims{Issuer: issuer, Subject: "external-1", Audience: []string{audience}, Nonce: raw, ExpiresAt: v.now.Add(time.Minute).Unix(), IssuedAt: v.now.Add(-time.Minute).Unix(), AuthenticationTime: v.now.Unix(), Email: &email, EmailVerified: &verified, GivenName: &given, FamilyName: &family}, nil
}

type staleAuthTimeVerifier struct{ now time.Time }

func (v staleAuthTimeVerifier) VerifyIDToken(_ context.Context, raw, issuer, audience string) (*upstreamprovider.IDTokenClaims, error) {
	return &upstreamprovider.IDTokenClaims{Issuer: issuer, Subject: "external-1", Audience: []string{audience}, Nonce: raw, ExpiresAt: v.now.Add(time.Minute).Unix(), IssuedAt: v.now.Add(-time.Minute).Unix(), AuthenticationTime: v.now.Add(-time.Minute).Unix()}, nil
}

func oidcTestHandler(t *testing.T, registration bool) (*Store, *Handler, testOIDCSource, *memoryTransactionStore, time.Time) {
	t.Helper()
	s, _ := testStore(t)
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	def := emailCollection()
	def.ProviderIDs = []string{"google"}
	def.RegistrationEnabled = registration
	if _, err := s.CreateDefinition(context.Background(), def, allowAll()); err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(s, "https://id.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	source := testOIDCSource{provider: OIDCProviderConfig{Info: ProviderInfo{ID: "google", Name: "Google"}, Config: upstreamprovider.Config{Kind: upstreamprovider.ProviderKindOIDC, Issuer: "https://idp.example.test", AuthorizationEndpoint: "https://idp.example.test/authorize", TokenEndpoint: "https://idp.example.test/token", JWKSURI: "https://idp.example.test/jwks", ClientID: "client", Scopes: []string{"openid", "email", "profile"}}}}
	txs := &memoryTransactionStore{}
	h.oidc.source, h.oidc.transactions, h.oidc.now = source, txs, func() time.Time { return now }
	h.oidc.exchange = func(upstreamprovider.Config, string) (upstreamprovider.TokenExchanger, error) {
		return testExchanger{}, nil
	}
	h.oidc.verify = func(upstreamprovider.Config) (upstreamprovider.TokenVerifier, error) {
		return testVerifier{now: now}, nil
	}
	return s, h, source, txs, now
}

func startOIDCTestFlow(t *testing.T, h *Handler, txs *memoryTransactionStore, mode string, session *http.Cookie) (*httptest.ResponseRecorder, upstreamprovider.Transaction) {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "https://id.example.test/auth/user-tables/members/oidc/google/start", nil)
	request.SetPathValue("collection", "members")
	request.SetPathValue("provider", "google")
	if mode != "" {
		request.URL.RawQuery = "mode=" + url.QueryEscape(mode)
	}
	if session != nil {
		request.AddCookie(session)
	}
	response := httptest.NewRecorder()
	h.OIDCStart(response, request)
	if response.Code != http.StatusFound {
		t.Fatalf("start status=%d body=%s", response.Code, response.Body.String())
	}
	location, err := url.Parse(response.Header().Get("Location"))
	if err != nil || location.Query().Get("state") == "" {
		t.Fatalf("location=%q err=%v", response.Header().Get("Location"), err)
	}
	state := location.Query().Get("state")
	tx, ok := txs.txs[upstreamprovider.DigestSHA256(state)]
	if !ok || tx.UserTableID != "members" {
		t.Fatalf("transaction=%+v", tx)
	}
	return response, tx
}

func completeOIDCTestFlow(t *testing.T, h *Handler, start *httptest.ResponseRecorder, session *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	location, _ := url.Parse(start.Header().Get("Location"))
	request := httptest.NewRequest(http.MethodGet, "https://id.example.test/upstream/google/callback?state="+url.QueryEscape(location.Query().Get("state"))+"&code=code", nil)
	request.SetPathValue("providerID", "google")
	for _, cookie := range start.Result().Cookies() {
		request.AddCookie(cookie)
	}
	if session != nil {
		request.AddCookie(session)
	}
	response := httptest.NewRecorder()
	h.oidc.Callback(response, request)
	return response
}

func TestUserTableOIDCRegistrationAndLinkedLogin(t *testing.T) {
	s, h, _, txs, _ := oidcTestHandler(t, true)
	start, tx := startOIDCTestFlow(t, h, txs, "", nil)
	h.oidc.exchange = func(upstreamprovider.Config, string) (upstreamprovider.TokenExchanger, error) {
		return testExchanger{token: tx.Nonce}, nil
	}
	response := completeOIDCTestFlow(t, h, start, nil)
	session := cookieValue(response.Result().Cookies(), "goauthy_lc_session_members")
	if response.Code != http.StatusSeeOther || session == "" {
		t.Fatalf("callback status=%d location=%q cookies=%+v body=%s", response.Code, response.Header().Get("Location"), response.Result().Cookies(), response.Body.String())
	}
	user, err := s.UserForToken(context.Background(), "members", session)
	if err != nil || user.Identifier != "oidc-user@example.test" || user.Fields["display_name"] != "OIDC User" {
		t.Fatalf("user=%+v err=%v", user, err)
	}
	key := upstreamprovider.SubjectResult{ProviderID: "google", Subject: "external-1"}.ExternalKey()
	if _, found, err := s.FindExternalUser(context.Background(), "members", "google", key); err != nil || !found {
		t.Fatalf("linked=true err=%v", err)
	}
	start, tx = startOIDCTestFlow(t, h, txs, "", nil)
	h.oidc.exchange = func(upstreamprovider.Config, string) (upstreamprovider.TokenExchanger, error) {
		return testExchanger{token: tx.Nonce}, nil
	}
	response = completeOIDCTestFlow(t, h, start, nil)
	if response.Code != http.StatusSeeOther || cookieValue(response.Result().Cookies(), "goauthy_lc_session_members") == "" {
		t.Fatalf("linked callback status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestProviderMFAConfigurationChangeFailsCommitFence(t *testing.T) {
	path, value := "$.amr", "mfa"
	before := OIDCProviderConfig{Info: ProviderInfo{ID: "google"}, Config: upstreamprovider.Config{Kind: upstreamprovider.ProviderKindOIDC, ProviderSource: "registry", RuntimeVersion: "runtime-1", Issuer: "https://idp.example.test", ClientID: "client", MFAClaimPath: &path, MFAClaimValue: &value}}
	after := before
	after.Config.RuntimeVersion = "runtime-2"
	if sameProviderMFAConfiguration(before, after) {
		t.Fatal("runtime version change must reject the provider MFA commit")
	}
	after = before
	changedPath := "$.acr"
	after.Config.MFAClaimPath = &changedPath
	if sameProviderMFAConfiguration(before, after) {
		t.Fatal("MFA claim mapping change must reject the provider MFA commit")
	}
	if !sameProviderMFAConfiguration(before, before) {
		t.Fatal("identical provider configuration rejected")
	}
}

func TestUserTableOIDCRegistrationPolicyDeniesUnknownAccount(t *testing.T) {
	_, h, _, txs, _ := oidcTestHandler(t, false)
	start, tx := startOIDCTestFlow(t, h, txs, "", nil)
	h.oidc.exchange = func(upstreamprovider.Config, string) (upstreamprovider.TokenExchanger, error) {
		return testExchanger{token: tx.Nonce}, nil
	}
	response := completeOIDCTestFlow(t, h, start, nil)
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "No linked account") {
		t.Fatalf("callback status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestUserTableOIDCLinksAuthenticatedAccount(t *testing.T) {
	s, h, _, txs, _ := oidcTestHandler(t, true)
	user, err := s.Register(context.Background(), "members", RegistrationInput{Identifier: "member@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Member"}})
	if err != nil {
		t.Fatal(err)
	}
	login, err := s.Authenticate(context.Background(), "members", user.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	session := &http.Cookie{Name: "goauthy_lc_session_members", Value: login.Token}
	digest, err := tokenDigest(login.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.grantReauth(context.Background(), "members", user.ID, digest); err != nil {
		t.Fatal(err)
	}
	start, tx := startOIDCTestFlow(t, h, txs, "link", session)
	if tx.UserTableLinkUserID != user.ID {
		t.Fatalf("link user=%q want=%q", tx.UserTableLinkUserID, user.ID)
	}
	h.oidc.exchange = func(upstreamprovider.Config, string) (upstreamprovider.TokenExchanger, error) {
		return testExchanger{token: tx.Nonce}, nil
	}
	response := completeOIDCTestFlow(t, h, start, session)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("link callback status=%d body=%s", response.Code, response.Body.String())
	}
	if s.hasReauth(context.Background(), "members", user.ID, digest) {
		t.Fatal("provider link did not consume reauthentication grant")
	}
	links, err := s.ListExternalLinks(context.Background(), "members", user.ID)
	if err != nil || len(links) != 1 || links[0].ProviderID != "google" {
		t.Fatalf("links=%+v err=%v", links, err)
	}
	def := emailCollection()
	def.ProviderIDs = []string{}
	if _, err := s.UpdateDefinition(context.Background(), "members", 1, def, allowAll()); !errors.Is(err, ErrConflict) {
		t.Fatalf("provider removal with link error=%v", err)
	}
}

func TestUserTableOIDCReauthRequiresLinkedIdentityAndGrantsSession(t *testing.T) {
	s, h, _, txs, _ := oidcTestHandler(t, true)
	user, err := s.Register(context.Background(), "members", RegistrationInput{Identifier: "member@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Member"}})
	if err != nil {
		t.Fatal(err)
	}
	login, err := s.Authenticate(context.Background(), "members", user.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := tokenDigest(login.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.grantReauth(context.Background(), "members", user.ID, digest); err != nil {
		t.Fatal(err)
	}
	key := upstreamprovider.SubjectResult{ProviderID: "google", Subject: "external-1"}.ExternalKey()
	if err := s.LinkExternal(context.Background(), "members", user.ID, digest, "google", key); err != nil {
		t.Fatal(err)
	}
	session := &http.Cookie{Name: "goauthy_lc_session_members", Value: login.Token}
	start, tx := startOIDCTestFlow(t, h, txs, "reauth", session)
	if !tx.UserTableReauth {
		t.Fatal("reauth transaction flag is false")
	}
	location, _ := url.Parse(start.Header().Get("Location"))
	if location.Query().Get("prompt") != "login" || location.Query().Get("max_age") != "0" {
		t.Fatalf("reauth query=%v", location.Query())
	}
	h.oidc.exchange = func(upstreamprovider.Config, string) (upstreamprovider.TokenExchanger, error) {
		return testExchanger{token: tx.Nonce}, nil
	}
	response := completeOIDCTestFlow(t, h, start, session)
	if response.Code != http.StatusSeeOther || !s.hasReauth(context.Background(), "members", user.ID, digest) {
		t.Fatalf("reauth status=%d granted=%v body=%s", response.Code, s.hasReauth(context.Background(), "members", user.ID, digest), response.Body.String())
	}
	links := h.providerLinks(context.Background(), Definition{ID: "members", ProviderIDs: []string{"google"}}, map[string]bool{"google": true}, "link")
	if len(links) != 1 || links[0].ReauthURL == "" {
		t.Fatalf("provider links=%+v", links)
	}
}

func TestUserTableOIDCLinkFailsWhenSessionRevokedBeforeCallback(t *testing.T) {
	s, h, _, txs, _ := oidcTestHandler(t, true)
	user, err := s.Register(context.Background(), "members", RegistrationInput{Identifier: "member@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Member"}})
	if err != nil {
		t.Fatal(err)
	}
	login, err := s.Authenticate(context.Background(), "members", user.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := tokenDigest(login.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.grantReauth(context.Background(), "members", user.ID, digest); err != nil {
		t.Fatal(err)
	}
	session := &http.Cookie{Name: "goauthy_lc_session_members", Value: login.Token}
	start, tx := startOIDCTestFlow(t, h, txs, "link", session)
	if err := s.RevokeToken(context.Background(), "members", login.Token); err != nil {
		t.Fatal(err)
	}
	h.oidc.exchange = func(upstreamprovider.Config, string) (upstreamprovider.TokenExchanger, error) {
		return testExchanger{token: tx.Nonce}, nil
	}
	response := completeOIDCTestFlow(t, h, start, session)
	if response.Code == http.StatusSeeOther {
		t.Fatalf("callback status=%d body=%s", response.Code, response.Body.String())
	}
	key := upstreamprovider.SubjectResult{ProviderID: "google", Subject: "external-1"}.ExternalKey()
	if _, found, err := s.FindExternalUser(context.Background(), "members", "google", key); err != nil || found {
		t.Fatalf("found=%v err=%v", found, err)
	}
}

func TestUserTableOIDCReauthRejectsStaleAuthenticationTime(t *testing.T) {
	s, h, _, txs, now := oidcTestHandler(t, true)
	user, err := s.Register(context.Background(), "members", RegistrationInput{Identifier: "member@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Member"}})
	if err != nil {
		t.Fatal(err)
	}
	login, err := s.Authenticate(context.Background(), "members", user.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := tokenDigest(login.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.grantReauth(context.Background(), "members", user.ID, digest); err != nil {
		t.Fatal(err)
	}
	key := upstreamprovider.SubjectResult{ProviderID: "google", Subject: "external-1"}.ExternalKey()
	if err := s.LinkExternal(context.Background(), "members", user.ID, digest, "google", key); err != nil {
		t.Fatal(err)
	}
	session := &http.Cookie{Name: "goauthy_lc_session_members", Value: login.Token}
	start, tx := startOIDCTestFlow(t, h, txs, "reauth", session)
	h.oidc.exchange = func(upstreamprovider.Config, string) (upstreamprovider.TokenExchanger, error) {
		return testExchanger{token: tx.Nonce}, nil
	}
	h.oidc.verify = func(upstreamprovider.Config) (upstreamprovider.TokenVerifier, error) {
		return staleAuthTimeVerifier{now: now}, nil
	}
	response := completeOIDCTestFlow(t, h, start, session)
	if response.Code == http.StatusSeeOther || s.hasReauth(context.Background(), "members", user.ID, digest) {
		t.Fatalf("reauth status=%d granted=%v body=%s", response.Code, s.hasReauth(context.Background(), "members", user.ID, digest), response.Body.String())
	}
}

func TestUserTablePagesShowOnlySelectedProviders(t *testing.T) {
	s, h, source, _, _ := oidcTestHandler(t, true)
	httpSource := providerListSource{providers: []OIDCProviderConfig{source.provider, OIDCProviderConfig{Info: ProviderInfo{ID: "github", Name: "GitHub"}}}}
	h.oidc.source = httpSource
	response := httptest.NewRecorder()
	loginRequest := httptest.NewRequest(http.MethodGet, "https://id.example.test/auth/user-tables/members/login", nil)
	loginRequest.SetPathValue("collection", "members")
	h.LoginPage(response, loginRequest)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Continue with Google") || strings.Contains(response.Body.String(), "Continue with GitHub") {
		t.Fatalf("login provider filtering status=%d body=%s", response.Code, response.Body.String())
	}
	user, err := s.Register(context.Background(), "members", RegistrationInput{Identifier: "member@example.test", Password: "X7!cobalt-river", PasswordConfirmation: "X7!cobalt-river", Fields: map[string]any{"display_name": "Member"}})
	if err != nil {
		t.Fatal(err)
	}
	key := upstreamprovider.SubjectResult{ProviderID: "google", Subject: "external-1"}.ExternalKey()
	session, err := s.Authenticate(context.Background(), "members", user.Identifier, "X7!cobalt-river")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := tokenDigest(session.Token)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.grantReauth(context.Background(), "members", user.ID, digest); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkExternal(context.Background(), "members", user.ID, digest, "google", key); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "https://id.example.test/auth/user-tables/members/account", nil)
	request.SetPathValue("collection", "members")
	request.AddCookie(&http.Cookie{Name: "goauthy_lc_session_members", Value: session.Token})
	response = httptest.NewRecorder()
	h.AccountPage(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Google connected") || strings.Contains(response.Body.String(), "GitHub connected") {
		t.Fatalf("account provider state status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestUserTableOIDCRealProtocolCallbackCreatesAccount(t *testing.T) {
	for _, test := range []struct {
		name       string
		trustedMFA bool
	}{{"primary", false}, {"trusted MFA", true}} {
		t.Run(test.name, func(t *testing.T) { testUserTableOIDCRealProtocolCallback(t, test.trustedMFA) })
	}
}

func testUserTableOIDCRealProtocolCallback(t *testing.T, trustedMFA bool) {
	s, _ := testStore(t)
	now := time.Date(2026, 12, 11, 13, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: private}, (&jose.SignerOptions{}).WithHeader("kid", "test-key"))
	if err != nil {
		t.Fatal(err)
	}
	var nonceMu sync.Mutex
	nonce := ""
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jwks":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []jose.JSONWebKey{{Key: private.Public(), KeyID: "test-key", Algorithm: "RS256", Use: "sig"}}})
		case "/token":
			nonceMu.Lock()
			currentNonce := nonce
			nonceMu.Unlock()
			claims := map[string]any{"iss": server.URL, "sub": "real-subject", "aud": "client", "nonce": currentNonce, "exp": now.Add(time.Minute).Unix(), "iat": now.Add(-time.Second).Unix(), "auth_time": now.Add(-30 * time.Second).Unix(), "amr": []string{"pwd", "mfa"}, "email": "real@example.test", "email_verified": true, "given_name": "Real", "family_name": "User"}
			payload, _ := json.Marshal(claims)
			object, signErr := signer.Sign(payload)
			if signErr != nil {
				http.Error(w, "sign", http.StatusInternalServerError)
				return
			}
			idToken, _ := object.CompactSerialize()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "access", "token_type": "Bearer", "id_token": idToken})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	def := emailCollection()
	def.ProviderIDs = []string{"google"}
	if trustedMFA {
		def.TrustedMFAProviderIDs = []string{"google"}
		def.ForceMFA = true
	}
	if _, err := s.CreateDefinition(context.Background(), def, allowAll()); err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(s, "https://id.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	source := testOIDCSource{provider: OIDCProviderConfig{Info: ProviderInfo{ID: "google", Name: "Google"}, Secret: "test-client-secret-value", Config: upstreamprovider.Config{Kind: upstreamprovider.ProviderKindOIDC, Issuer: server.URL, AuthorizationEndpoint: server.URL + "/authorize", TokenEndpoint: server.URL + "/token", JWKSURI: server.URL + "/jwks", ClientID: "client", Scopes: []string{"openid", "email", "profile"}}}}
	mfaPath, mfaValue := "$.amr[*]", "mfa"
	source.provider.Config.MFAClaimPath = &mfaPath
	source.provider.Config.MFAClaimValue = &mfaValue
	txs := &memoryTransactionStore{}
	h.oidc.source, h.oidc.transactions, h.oidc.client, h.oidc.now = source, txs, server.Client(), func() time.Time { return now }
	start, _ := startOIDCTestFlow(t, h, txs, "", nil)
	if _, err := h.oidc.exchangeProvider(source.provider); err != nil {
		t.Fatalf("configure token exchanger: %v", err)
	}
	if _, err := h.oidc.verifyProvider(source.provider); err != nil {
		t.Fatalf("configure token verifier: %v", err)
	}
	location, _ := url.Parse(start.Header().Get("Location"))
	nonceMu.Lock()
	nonce = location.Query().Get("nonce")
	nonceMu.Unlock()
	response := completeOIDCTestFlow(t, h, start, nil)
	session := cookieValue(response.Result().Cookies(), "goauthy_lc_session_members")
	user, err := s.UserForToken(context.Background(), "members", session)
	if response.Code != http.StatusSeeOther || err != nil || user.Identifier != "real@example.test" || user.Fields["display_name"] != "Real User" {
		t.Fatalf("status=%d location=%q user=%+v err=%v body=%s", response.Code, response.Header().Get("Location"), user, err, response.Body.String())
	}
	if trustedMFA {
		digest, _ := tokenDigest(session)
		assurance, err := s.DirectSessionMFAAuthentication(context.Background(), "members", user.ID, digest)
		if err != nil || !assurance.VerifiedAt.Equal(now.Add(-30*time.Second)) {
			t.Fatalf("signed upstream MFA time=%+v err=%v", assurance, err)
		}
	}

}

func TestUserTableAppleFormPostBridgesToGetCallback(t *testing.T) {
	_, h, _, _, _ := oidcTestHandler(t, true)
	h.oidc.source = testOIDCSource{provider: OIDCProviderConfig{Info: ProviderInfo{ID: "apple", Name: "Apple"}, Config: upstreamprovider.Config{Kind: upstreamprovider.ProviderKindOIDC, Issuer: "https://appleid.apple.com", AuthorizationEndpoint: "https://appleid.apple.com/auth/authorize", TokenEndpoint: "https://appleid.apple.com/auth/token", JWKSURI: "https://appleid.apple.com/auth/keys", ClientID: "client", Scopes: []string{"openid", "email"}}}}
	form := url.Values{"state": {"state-value"}, "code": {"code-value"}}
	request := httptest.NewRequest(http.MethodPost, "https://id.example.test/upstream/apple/callback", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetPathValue("providerID", "apple")
	request.AddCookie(&http.Cookie{Name: oidcStateCookie, Value: "state-value"})
	request.AddCookie(&http.Cookie{Name: oidcBindingCookie, Value: "binding-value"})
	response := httptest.NewRecorder()
	h.OIDCCallbackOr(http.NotFoundHandler()).ServeHTTP(response, request)
	location, err := url.Parse(response.Header().Get("Location"))
	if response.Code != http.StatusSeeOther || err != nil || location.Path != "/upstream/apple/callback" || location.Query().Get("state") != "state-value" || location.Query().Get("code") != "code-value" {
		t.Fatalf("status=%d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
}

type providerListSource struct{ providers []OIDCProviderConfig }

func (s providerListSource) ListProviders(context.Context) ([]ProviderInfo, error) {
	out := make([]ProviderInfo, 0, len(s.providers))
	for _, provider := range s.providers {
		out = append(out, provider.Info)
	}
	return out, nil
}

func (s providerListSource) ResolveProvider(_ context.Context, id string) (OIDCProviderConfig, error) {
	for _, provider := range s.providers {
		if provider.Info.ID == id {
			return provider, nil
		}
	}
	return OIDCProviderConfig{}, errors.New("not found")
}
