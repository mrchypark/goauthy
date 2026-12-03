package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestReadinessUsesSuppliedManagedCheck(t *testing.T) {
	for _, tc := range []struct {
		name  string
		check func(context.Context) error
		want  int
	}{
		{"missing", nil, http.StatusServiceUnavailable},
		{"not ready", func(context.Context) error { return errors.New("unavailable") }, http.StatusServiceUnavailable},
		{"ready", func(context.Context) error { return nil }, http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			newHandlerWithReadinessCheck(tc.check, nil).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			if response.Code != tc.want {
				t.Fatalf("status=%d want=%d", response.Code, tc.want)
			}
		})
	}
}

func TestManagedReadinessWithDynamicDCRTrustValidator(t *testing.T) {
	db, err := rhiza.Open(t.Context(), rhiza.Config{NodeID: "managed-ready-test", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := storage.Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}

	sum := sha256.Sum256([]byte("managed-dcr-policy"))
	configDigest := base64.RawURLEncoding.EncodeToString(sum[:])

	members := []string{"node-0", "node-1", "node-2"}
	transitionActive := false
	provider := storage.MembershipProviderFunc(func(context.Context) (storage.MembershipSnapshot, error) {
		return storage.MembershipSnapshot{
			Managed:          true,
			LocalNodeID:      "node-0",
			MemberIDs:        members,
			Generation:       1,
			TopologyVersion:  "cfg:1/rv:1",
			TransitionActive: transitionActive,
		}, nil
	})
	if err := storage.EnsureDCRSoftwareStatementTrustForMembership(t.Context(), db, configDigest, provider); err != nil {
		t.Fatal(err)
	}

	h := newHandlerWithReadinessCheck(
		func(ctx context.Context) error { return storage.Ready(ctx, db) },
		nil,
		func(ctx context.Context) error {
			return storage.CheckDCRSoftwareStatementTrustForMembership(ctx, db, configDigest, provider)
		},
	)

	// Steady state -> 204
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("steady /readyz status=%d, want 204", rec.Code)
	}

	// Transition active -> 503
	transitionActive = true
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("transition active /readyz status=%d, want 503", rec.Code)
	}

	// Drifted topology -> 503 until converged
	transitionActive = false
	members = []string{"node-0b", "node-1", "node-2"}
	providerDrifted := storage.MembershipProviderFunc(func(context.Context) (storage.MembershipSnapshot, error) {
		return storage.MembershipSnapshot{
			Managed:         true,
			LocalNodeID:     "node-0b",
			MemberIDs:       members,
			Generation:      1,
			TopologyVersion: "cfg:3/rv:2",
		}, nil
	})
	hDrifted := newHandlerWithReadinessCheck(
		func(ctx context.Context) error { return storage.Ready(ctx, db) },
		nil,
		func(ctx context.Context) error {
			return storage.CheckDCRSoftwareStatementTrustForMembership(ctx, db, configDigest, providerDrifted)
		},
	)
	rec = httptest.NewRecorder()
	hDrifted.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("drifted /readyz status=%d, want 503", rec.Code)
	}

	if err := storage.EnsureDCRSoftwareStatementTrustForMembership(t.Context(), db, configDigest, providerDrifted); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	hDrifted.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("converged /readyz status=%d, want 204", rec.Code)
	}
}
