package saas

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"testing"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func managedDeliveryFixture(t *testing.T) (*refreshFixture, UseGrant, func() (any, error)) {
	t.Helper()
	f, c, g := useRefreshFixture(t)
	f.p.http.base = f.server.Client().Transport.(*http.Transport).Clone()
	f.p.http.resolver = testResolver{addrs: []netip.Addr{netip.MustParseAddr("8.8.8.8")}}
	f.p.http.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, f.server.Listener.Addr().String())
	}
	t.Cleanup(f.p.CloseConnections)
	if _, err := storage.Execute(f.ctx, f.s.db, rhiza.ExecuteRequest{RequestID: "test-managed-policy", SQL: `UPDATE saas_providers SET connector_json='{"refresh":{"enabled":true,"strategy":"on_demand","refresh_before":"1h"}}',auth_endpoint='https://example.com/authorize',token_endpoint='https://example.com/token',identity_endpoint='https://example.com/identity' WHERE id='provider'`}); err != nil {
		t.Fatal(err)
	}
	deliver := func() (any, error) {
		return f.s.DeliverManagedCredential(f.ctx, f.p, g.Owner, c.ID, g.ID, g.Resource, credentialAuthority())
	}
	return f, g, deliver
}
func TestManagedDeliveryConcurrent(t *testing.T) {
	t.Parallel()
	f, g, deliver := managedDeliveryFixture(t)
	results := make(chan error, 6)
	for range 6 {
		go func() {
			out, err := deliver()
			if err == nil && (out.(OAuth2Delivery).CredentialVersion != 2 || out.(OAuth2Delivery).ConnectionGeneration != g.Generation) {
				t.Error("wrong delivery binding")
			}
			results <- err
		}()
	}
	for range 6 {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if f.tokenCalls.Load() != 1 || f.identityCalls.Load() != 1 {
		t.Fatalf("token=%d identity=%d", f.tokenCalls.Load(), f.identityCalls.Load())
	}
}

func TestManagedDeliveryEligibility(t *testing.T) {
	for _, scenario := range []string{"no-opt-in", "manual", "disabled", "missing-refresh", "uncertain", "revoked-during-refresh", "expired-consent"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			f, g, deliver := managedDeliveryFixture(t)
			update := func(sql string, args ...any) {
				t.Helper()
				if _, err := storage.Execute(f.ctx, f.s.db, rhiza.ExecuteRequest{RequestID: "eligibility-" + scenario, SQL: sql, Args: args}); err != nil {
					t.Error(err)
				}
			}
			switch scenario {
			case "no-opt-in":
				update("UPDATE saas_use_grants SET allow_refresh=0 WHERE id=?", g.ID)
			case "manual":
				update(`UPDATE saas_providers SET connector_json='{"refresh":{"enabled":true,"strategy":"manual"}}'`)
			case "disabled":
				update(`UPDATE saas_providers SET connector_json='{"refresh":{"enabled":false}}'`)
			case "missing-refresh":
				value := sealCredentialForTest(t, f, f.b, credential{AccountID: "account-1", AccessToken: "expired", ExpiresAtUnixMS: f.s.now() - 1, Scopes: []string{"openid"}})
				update("UPDATE saas_connection_credentials SET credential=? WHERE connection_id=?", value, g.ConnectionID)
			case "expired-consent":
				update("UPDATE saas_use_grants SET expires_at_unix_ms=? WHERE id=?", f.s.now()-1, g.ID)
			case "uncertain":
				f.mode.Store("http-failure")
			case "revoked-during-refresh":
				f.beforeTokenReply = func() { update("UPDATE saas_use_grants SET revoked=1 WHERE id=?", g.ID) }
			}
			out, err := deliver()
			switch scenario {
			case "no-opt-in", "manual", "disabled":
				if err != nil || out.(OAuth2Delivery).CredentialVersion != 1 {
					t.Fatalf("current delivery: %v", err)
				}
			case "uncertain", "revoked-during-refresh":
				if !errors.Is(err, ErrRefreshUncertain) {
					t.Fatalf("expected uncertain, got %v", err)
				}
				if _, err = deliver(); err == nil || f.tokenCalls.Load() != 1 {
					t.Fatal("ambiguous exchange retried")
				}
				return
			default:
				if err == nil {
					t.Fatal("unexpected successful delivery")
				}
			}
			if f.tokenCalls.Load() != 0 {
				t.Fatal("unexpected provider refresh")
			}
		})
	}
}

func TestWorkloadRequiresServiceAccountAndReviewedVersion(t *testing.T) {
	t.Parallel()
	f, client, g := useRefreshFixture(t)
	in := UseGrantInput{ConsumerClientID: client.ID, Mode: "credential_delivery", Purpose: "workload", ExpiresAt: f.s.now() + 60000, AllowWorkload: true}
	if _, err := f.s.CreateUseGrant(f.ctx, g.Owner, g.CollectionID, g.ConnectionID, g.Resource, in, credentialAuthority()); !errors.Is(err, ErrUseGrantInvalid) {
		t.Fatalf("unreviewed credential: %v", err)
	}
	version := int64(1)
	in.ReviewedCredentialVersion = &version
	if _, err := f.s.CreateUseGrant(f.ctx, g.Owner, g.CollectionID, g.ConnectionID, g.Resource, in, credentialAuthority()); err == nil {
		t.Fatal("human client accepted for workload use")
	}
	if _, err := f.s.UpdateUseGrant(f.ctx, g.Owner, g.CollectionID, g.ConnectionID, g.ID, g.Revision, UseGrantUpdateInput{Purpose: "workload", ExpiresAt: g.ExpiresAt, AllowWorkload: true, ReviewedCredentialVersion: &version}, credentialAuthority()); err == nil {
		t.Fatal("converted a human client to workload use")
	}
}
