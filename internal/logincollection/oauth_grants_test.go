package logincollection

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestUserTablePasswordAndCrossClientExchangeHTTP(t *testing.T) {
	s, ctx := testStore(t)
	oidcEnabled := true
	for _, definition := range []DefinitionInput{func() DefinitionInput {
		definition := emailCollection()
		definition.OIDCEnabled = &oidcEnabled
		return definition
	}(), func() DefinitionInput {
		definition := emailCollection()
		definition.ID, definition.Name, definition.OIDCEnabled = "guests", "Guests", &oidcEnabled
		return definition
	}()} {
		if _, err := s.CreateDefinition(ctx, definition, allowAll()); err != nil {
			t.Fatal(err)
		}
	}
	user, err := s.CreateUser(ctx, "members", AdminUserInput{
		Identifier: "member@example.test", Password: "X7!cobalt-river", EmailVerified: true,
		Fields: map[string]any{"display_name": "Member"},
	}, allowAll())
	if err != nil {
		t.Fatal(err)
	}
	keyringDirectory := t.TempDir()
	masterKey := make([]byte, 32)
	if _, err := rand.Read(masterKey); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyringDirectory, "master"), []byte(base64.RawURLEncoding.EncodeToString(masterKey)), 0o600); err != nil {
		t.Fatal(err)
	}
	keyring, err := oidc.LoadKeyring(keyringDirectory, "master")
	if err != nil {
		t.Fatal(err)
	}
	managed := clients.NewStore(s.db, keyring)
	guard := allowAll()
	createClient := func(id, tableID string, grants []string) (clients.Client, string) {
		t.Helper()
		client, err := managed.CreateWithGuard(ctx, clients.NewRequest{
			ID: id, Confidential: true, Scopes: []string{"openid"}, DefaultScopes: []string{"openid"},
			GrantTypes: grants, UserTableID: tableID, UserTableIDPresent: true,
		}, guard)
		if err != nil {
			t.Fatal(err)
		}
		secret, err := managed.ReadSecretWithGuard(ctx, client.ID, guard)
		if err != nil {
			t.Fatal(err)
		}
		return client, secret
	}
	passwordClient, passwordSecret := createClient("table-password", "members", []string{"password"})
	sameTableClient, sameTableSecret := createClient("table-exchange", "members", []string{oauth.TokenExchangeGrantType})
	differentTableClient, differentTableSecret := createClient("guest-exchange", "guests", []string{oauth.TokenExchangeGrantType})

	passwordUsers, err := identity.NewStore(s.db)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signingKey := oidc.SigningKey{Private: private, PublicJWK: jose.JSONWebKey{Key: public, KeyID: "table-grants", Algorithm: "EdDSA", Use: "sig"}}
	hmacSecret := make([]byte, 32)
	if _, err := rand.Read(hmacSecret); err != nil {
		t.Fatal(err)
	}
	server, err := oauth.NewServerWithOIDC(ctx, s.db, hmacSecret, "bootstrap-client", "bootstrap-client-secret", "http://localhost/callback", nil, oauth.OIDCConfig{
		Issuer: "http://127.0.0.1", PasswordUsers: passwordUsers, ManagedClients: managed,
		LoadSigningKey: func(context.Context) (oidc.SigningKey, error) { return signingKey, nil },
		UserTablePasswordAuthenticate: func(ctx context.Context, tableID, identifier, password string) (oauth.UserTablePasswordAuthentication, error) {
			login, err := s.Authenticate(ctx, tableID, identifier, password)
			if err != nil {
				return oauth.UserTablePasswordAuthentication{}, err
			}
			session, err := s.OIDCTableSession(ctx, tableID, login.Token)
			if err != nil {
				return oauth.UserTablePasswordAuthentication{}, err
			}
			return oauth.UserTablePasswordAuthentication{UserID: session.UserID, SessionDigest: session.ID, AuthenticatedAt: session.CreatedAt}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	post := func(clientID, secret string, values url.Values) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/oidc/token", strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.SetBasicAuth(clientID, secret)
		response := httptest.NewRecorder()
		server.TokenHandler().ServeHTTP(response, request)
		return response
	}
	decodeAccessToken := func(response *httptest.ResponseRecorder) string {
		t.Helper()
		var body struct {
			AccessToken string `json:"access_token"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.AccessToken == "" {
			t.Fatalf("token response=%q err=%v", response.Body.String(), err)
		}
		return body.AccessToken
	}

	passwordResponse := post(passwordClient.ID, passwordSecret, url.Values{"grant_type": {"password"}, "username": {"member@example.test"}, "password": {"X7!cobalt-river"}})
	if passwordResponse.Code != http.StatusOK {
		t.Fatalf("password grant status=%d body=%s", passwordResponse.Code, passwordResponse.Body.String())
	}
	subjectToken := decodeAccessToken(passwordResponse)
	sourceSID, sourceAuthTime, sourceExpiry := tableGrantSession(t, ctx, s.db, passwordClient.ID, user.ID)
	assertTableGrantSessionClient(t, ctx, s.db, sourceSID, passwordClient.ID)

	sameTableResponse := post(sameTableClient.ID, sameTableSecret, url.Values{
		"grant_type": {oauth.TokenExchangeGrantType}, "subject_token": {subjectToken}, "subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
	})
	if sameTableResponse.Code != http.StatusOK {
		t.Fatalf("same-table exchange status=%d body=%s", sameTableResponse.Code, sameTableResponse.Body.String())
	}
	_ = decodeAccessToken(sameTableResponse)
	exchangedSID, exchangedAuthTime, exchangedExpiry := tableGrantSession(t, ctx, s.db, sameTableClient.ID, user.ID)
	assertTableGrantSessionClient(t, ctx, s.db, exchangedSID, sameTableClient.ID)
	if exchangedAuthTime != sourceAuthTime || exchangedExpiry != sourceExpiry {
		t.Fatalf("exchange extended table authentication auth_time=%d/%d expiry=%d/%d", exchangedAuthTime, sourceAuthTime, exchangedExpiry, sourceExpiry)
	}

	differentTableResponse := post(differentTableClient.ID, differentTableSecret, url.Values{
		"grant_type": {oauth.TokenExchangeGrantType}, "subject_token": {subjectToken}, "subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
	})
	if differentTableResponse.Code != http.StatusBadRequest {
		t.Fatalf("different-table exchange status=%d body=%s", differentTableResponse.Code, differentTableResponse.Body.String())
	}
	var denial struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(differentTableResponse.Body.Bytes(), &denial); err != nil || denial.Error != "invalid_grant" {
		t.Fatalf("different-table exchange error=%q body=%s err=%v", denial.Error, differentTableResponse.Body.String(), err)
	}
}

func tableGrantSession(t *testing.T, ctx context.Context, db storage.Database, clientID, userID string) (string, int64, int64) {
	t.Helper()
	result, err := db.Query(ctx, rhiza.QueryRequest{
		SQL:  `SELECT sid,authenticated_at_unix_ms,expires_at_unix_ms FROM user_table_oidc_sessions WHERE client_id=? AND user_id=?`,
		Args: []any{clientID, userID}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 3 {
		t.Fatalf("table OIDC session client=%q rows=%v err=%v", clientID, result.Rows, err)
	}
	sid, sidOK := result.Rows[0][0].(string)
	authTime, authOK := result.Rows[0][1].(int64)
	expiresAt, expiryOK := result.Rows[0][2].(int64)
	if !sidOK || !authOK || !expiryOK {
		t.Fatalf("table OIDC session client=%q row=%v", clientID, result.Rows[0])
	}
	return sid, authTime, expiresAt
}

func assertTableGrantSessionClient(t *testing.T, ctx context.Context, db storage.Database, sid, clientID string) {
	t.Helper()
	result, err := db.Query(ctx, rhiza.QueryRequest{
		SQL:         `SELECT 1 FROM oidc_session_clients WHERE sid=? AND client_id=?`,
		Args:        []any{sid, clientID},
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil || len(result.Rows) != 1 {
		t.Fatalf("OIDC session client sid=%q client=%q rows=%v err=%v", sid, clientID, result.Rows, err)
	}
}
