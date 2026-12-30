package saas

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestProactiveRefreshWorkerRefreshesDueCredentialsAndRecoversReusableLease(t *testing.T) {
	t.Parallel()
	f := newRefreshFixture(t, "acct-1")
	now := time.Now().UnixMilli()
	f.s.now = func() int64 { return now }

	var mode atomic.Int32 // 0 = ok, 1 = 500 transient, 2 = invalid_grant permanent
	var tokenCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			n := tokenCalls.Add(1)
			switch mode.Load() {
			case 1:
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"server_error"}`))
				return
			case 2:
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "fresh-access-" + string(rune('0'+n)),
				"token_type":    "Bearer",
				"expires_in":    3600,
				"refresh_token": "reusable-refresh",
				"scope":         "openid",
			})
		case "/identity":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"sub":"acct-1"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Route ProviderStore outbound HTTP to srv with TLS trust.
	f.p.http.base = srv.Client().Transport.(*http.Transport).Clone()
	f.p.http.resolver = testResolver{addrs: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
	f.p.http.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	t.Cleanup(f.p.CloseConnections)

	// Configure provider with proactive strategy, 5m window, and reusable refresh tokens.
	if _, err := storage.Execute(f.ctx, f.s.db, rhiza.ExecuteRequest{
		RequestID: "test-proactive-provider",
		SQL:       `UPDATE saas_providers SET connector_json='{"refresh":{"enabled":true,"strategy":"proactive","refresh_before":"5m","token_rotation":"reusable"}}',auth_endpoint='https://example.com/authorize',token_endpoint='https://example.com/token',identity_endpoint='https://example.com/identity' WHERE id='provider'`,
	}); err != nil {
		t.Fatal(err)
	}
	// Replace fixture credential with one expiring in 2 minutes (inside the 5m refresh_before window).
	if _, err := storage.Execute(f.ctx, f.s.db, rhiza.ExecuteRequest{
		RequestID: "test-proactive-reset-cred",
		SQL:       `DELETE FROM saas_connection_credentials WHERE connection_id=?`,
		Args:      []any{f.b.ConnectionID},
	}); err != nil {
		t.Fatal(err)
	}
	cred := credential{
		AccountID:       "acct-1",
		AccessToken:     "initial-access",
		RefreshToken:    "reusable-refresh",
		ExpiresAtUnixMS: now + int64(2*time.Minute/time.Millisecond),
		Scopes:          []string{"openid"},
	}
	if err := f.s.Install(f.ctx, f.b, cred, credentialAuthority()); err != nil {
		t.Fatal(err)
	}

	// 1. Transient 500 error via RunProactiveRefreshBatch releases reusable claim back to ready with 30s backoff.
	mode.Store(1)
	res, err := f.s.RunProactiveRefreshBatch(f.ctx, f.p, 16)
	if err != nil || res.Scanned != 1 || res.Failed != 1 || res.Refreshed != 0 {
		t.Fatalf("expected 1 transient failure, got %+v err=%v", res, err)
	}
	status, err := f.s.OAuth2Status(f.ctx, f.b.Owner, f.b.CollectionID, f.b.ConnectionID, credentialAuthority())
	if err != nil || status.State != "ready" || status.Version != 1 {
		t.Fatalf("after transient failure status=%+v err=%v (want ready v1)", status, err)
	}
	// Backoff suppresses immediate re-scan in RunProactiveRefreshBatch.
	res, err = f.s.RunProactiveRefreshBatch(f.ctx, f.p, 16)
	if err != nil || res.Scanned != 0 {
		t.Fatalf("expected backoff to suppress scan, got %+v err=%v", res, err)
	}

	// 2. Simulate crashed pod leaving an expired 'refreshing' lease on a reusable provider.
	now += int64(31 * time.Second / time.Millisecond)
	if _, err := f.s.ClaimRefresh(f.ctx, f.b, credentialAuthority()); err != nil {
		t.Fatal(err)
	}
	// Advance past the 30s claim lease.
	now += refreshClaimLeaseMS + 1000
	status, err = f.s.OAuth2Status(f.ctx, f.b.Owner, f.b.CollectionID, f.b.ConnectionID, credentialAuthority())
	if err != nil || status.State != "ready" {
		t.Fatalf("expired reusable lease should report ready, got %+v err=%v", status, err)
	}

	// 3. RunProactiveRefreshBatch reclaims expired lease and commits token_version=2.
	mode.Store(0)
	res, err = f.s.RunProactiveRefreshBatch(f.ctx, f.p, 16)
	if err != nil || res.Refreshed != 1 || res.Failed != 0 {
		t.Fatalf("expected successful reclaim+refresh, got %+v err=%v", res, err)
	}
	status, err = f.s.OAuth2Status(f.ctx, f.b.Owner, f.b.CollectionID, f.b.ConnectionID, credentialAuthority())
	if err != nil || status.State != "ready" || status.Version != 2 {
		t.Fatalf("after proactive refresh status=%+v err=%v (want ready v2)", status, err)
	}

	// 4. Advance into the next refresh window and trigger permanent invalid_grant -> revokes cleanly.
	now += int64(57 * time.Minute / time.Millisecond)
	mode.Store(2)
	res, err = f.s.RunProactiveRefreshBatch(f.ctx, f.p, 16)
	if err != nil || res.Failed != 1 || res.Refreshed != 0 {
		t.Fatalf("expected permanent error, got %+v err=%v", res, err)
	}
	status, err = f.s.OAuth2Status(f.ctx, f.b.Owner, f.b.CollectionID, f.b.ConnectionID, credentialAuthority())
	if err != nil || status.State != "revoked" {
		t.Fatalf("after invalid_grant status=%+v err=%v (want revoked)", status, err)
	}
}

func TestProactiveBackfillInvalidClientAndReusableDeliveryWhileRefreshing(t *testing.T) {
	t.Parallel()
	f, client, g := useRefreshFixture(t)
	now := f.s.now()

	var mode atomic.Int32 // 0 = invalid_client (transient), 1 = ok
	var tokenCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			tokenCalls.Add(1)
			if mode.Load() == 0 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "fresh-access",
				"token_type":    "Bearer",
				"expires_in":    3600,
				"refresh_token": "reusable-refresh",
				"scope":         "openid",
			})
		case "/identity":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"sub":"account-1"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	f.p.http.base = srv.Client().Transport.(*http.Transport).Clone()
	f.p.http.resolver = testResolver{addrs: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
	f.p.http.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	t.Cleanup(f.p.CloseConnections)

	if _, err := storage.Execute(f.ctx, f.s.db, rhiza.ExecuteRequest{
		RequestID: "test-proactive-reusable-provider",
		SQL:       `UPDATE saas_providers SET connector_json='{"refresh":{"enabled":true,"strategy":"proactive","refresh_before":"5m","token_rotation":"reusable"}}',auth_endpoint='https://example.com/authorize',token_endpoint='https://example.com/token',identity_endpoint='https://example.com/identity' WHERE id='provider'`,
	}); err != nil {
		t.Fatal(err)
	}
	// Simulate a pre-v140 credential row with token_expiry_unix_ms IS NULL expiring in 2m.
	sealed := sealCredentialForTest(t, f, f.b, credential{
		AccountID:       "account-1",
		AccessToken:     "pre-v140-access",
		RefreshToken:    "reusable-refresh",
		ExpiresAtUnixMS: now + int64(2*time.Minute/time.Millisecond),
		Scopes:          []string{"openid"},
	})
	if _, err := storage.Execute(f.ctx, f.s.db, rhiza.ExecuteRequest{
		RequestID: "test-pre-v140-null-expiry",
		SQL:       `UPDATE saas_connection_credentials SET credential=?,token_expiry_unix_ms=NULL WHERE connection_id=?`,
		Args:      []any{sealed, f.b.ConnectionID},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Backfill populates token_expiry_unix_ms, and invalid_client backs off WITHOUT revoking.
	mode.Store(0)
	res, err := f.s.RunProactiveRefreshBatch(f.ctx, f.p, 16)
	if err != nil || res.Backfilled != 1 || res.Scanned != 1 || res.Failed != 1 {
		t.Fatalf("expected backfill=1 scanned=1 failed=1, got %+v err=%v", res, err)
	}
	status, err := f.s.OAuth2Status(f.ctx, f.b.Owner, f.b.CollectionID, f.b.ConnectionID, credentialAuthority())
	if err != nil || status.State != "ready" {
		t.Fatalf("invalid_client must NOT revoke; got %+v err=%v", status, err)
	}

	// 1b. During backoff, AllowRefresh=true DeliverManagedCredential respects backoff
	// and delivers the still-unexpired reusable access token without hitting /token again.
	out, err := f.s.DeliverManagedCredential(f.ctx, f.p, g.Owner, client.ID, g.ID, g.Resource, credentialAuthority())
	if err != nil {
		t.Fatalf("unexpired reusable credential must be delivered during backoff: %v", err)
	}
	if d, ok := out.(OAuth2Delivery); !ok || d.AccessToken != "pre-v140-access" {
		t.Fatalf("unexpected delivery during backoff: %+v", out)
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("expected backoff to suppress upstream /token call, got %d", tokenCalls.Load())
	}

	// 2. AllowRefresh=false grant can still deliver an unexpired reusable access token while refreshing.
	if _, err := storage.Execute(f.ctx, f.s.db, rhiza.ExecuteRequest{
		RequestID: "test-allow-refresh-false",
		SQL:       `UPDATE saas_use_grants SET allow_refresh=0 WHERE id=?`,
		Args:      []any{g.ID},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.ClaimRefresh(f.ctx, f.b, credentialAuthority()); err != nil {
		t.Fatal(err)
	}
	out, err = f.s.DeliverManagedCredential(f.ctx, f.p, g.Owner, client.ID, g.ID, g.Resource, credentialAuthority())
	if err != nil {
		t.Fatalf("reusable credential must remain deliverable while refreshing: %v", err)
	}
	if d, ok := out.(OAuth2Delivery); !ok || d.AccessToken != "pre-v140-access" {
		t.Fatalf("unexpected delivery: %+v", out)
	}
}
