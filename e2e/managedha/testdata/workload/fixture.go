// This file only enters a disposable kiri test image. No fixture HTTP
// endpoints are exposed by the GoAuthy handler.
package saas

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"time"
)

type fixtureDNS struct{}

func (fixtureDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
}

func KiriWorkloadFixture(ctx context.Context, p *ProviderStore, s *CredentialStore, m *clients.Store) error {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			fmt.Println("KIRI_FIXTURE_REFRESH")
			if r.FormValue("refresh_token") != "fixture-refresh" || r.FormValue("grant_type") != "refresh_token" {
				w.WriteHeader(400)
				return
			}
			time.Sleep(500 * time.Millisecond)
			io.WriteString(w, `{"access_token":"fixture-rotated","refresh_token":"fixture-new","expires_in":3600,"token_type":"Bearer"}`)
		case "/identity":
			if r.Header.Get("Authorization") != "Bearer fixture-rotated" {
				w.WriteHeader(401)
				return
			}
			io.WriteString(w, `{"sub":"fixture-account"}`)
		default:
			w.WriteHeader(404)
		}
	}))
	pool := x509.NewCertPool()
	pool.AddCert(upstream.Certificate())
	p.http.base = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	p.http.resolver = fixtureDNS{}
	p.http.dial = func(ctx context.Context, n, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, n, upstream.Listener.Addr().String())
	}
	guard := func() (string, []any) { return "1", nil }
	if _, err := m.GetWithGuard(ctx, "fixture-worker", guard); err == nil {
		return nil
	}
	const audience = "https://api.example.test/v1"
	const scope = "https://www.googleapis.com/auth/drive.file"
	client, err := m.CreateWithGuard(ctx, clients.NewRequest{ID: "fixture-worker", ServiceAccount: true, Confidential: true, GrantTypes: []string{"client_credentials"}, Scopes: []string{"goauthy.connections.use"}, DefaultScopes: []string{"goauthy.connections.use"}, Audiences: []string{audience}, DefaultAudiences: []string{audience}}, guard)
	if errors.Is(err, clients.ErrConflict) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: "kiri-workload-seed", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO custom_scopes(name,attr_include_id_json,attr_include_access_json,revision) VALUES('goauthy.connections.use','[]','[]',1)`},
		{SQL: `INSERT INTO identity_users(subject,username,password_phc) VALUES('fixture-owner','fixture-owner','unusable')`},
		{SQL: `INSERT INTO auth_collection_definitions(id,name,auth_method,enabled,revision,generation,fields_json,providers_json) VALUES('fixture-collection','Fixture','oauth2',1,1,'definition-generation','[]','["fixture-provider"]')`},
		{SQL: `INSERT INTO auth_collection_connections(id,collection_id,owner_subject,state,revision,definition_revision,metadata_json,generation) VALUES('fixture-connection','fixture-collection','fixture-owner','draft',1,1,'{}','fixture-generation')`},
	}}); err != nil {
		return err
	}
	if _, err := p.Create(ctx, ProviderInput{ID: "fixture-provider", Name: "Fixture", Kind: "oauth2", Enabled: true, ClientID: "client", ClientSecret: "fixture", CallbackURI: "https://issuer.example/callback", AuthorizationURL: "https://example.com/authorize", TokenURL: "https://example.com/token", Scopes: []string{scope}, AuthStyle: "header", IdentityEndpoint: "https://example.com/identity", SubjectField: "sub", OAuth2: &OAuth2Policy{Refresh: &RefreshPolicy{Enabled: true, Strategy: "on_demand"}}}, guard); err != nil {
		return err
	}
	b := credentialBinding{"fixture-owner", "fixture-collection", "fixture-connection", "fixture-provider", "fixture-generation", 1}
	if err := s.Install(ctx, b, credential{AccountID: "fixture-account", AccessToken: "fixture-expired", RefreshToken: "fixture-refresh", Scopes: []string{scope}, ExpiresAtUnixMS: s.now() - 1000}, guard); err != nil {
		return err
	}
	v := int64(1)
	g, err := s.CreateUseGrant(ctx, b.Owner, b.CollectionID, b.ConnectionID, audience, UseGrantInput{ConsumerClientID: client.ID, Mode: "credential_delivery", Purpose: "fixture", ExpiresAt: s.now() + 3600000, ReviewedCredentialVersion: &v, AllowWorkload: true, AllowRefresh: true}, guard)
	if err != nil {
		return err
	}
	fmt.Println("KIRI_FIXTURE_GRANT", g.ID)
	return nil
}
