package rbac

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/oauth"
)

type fakeConsentGrants struct {
	grants map[string][]string
}

func (f *fakeConsentGrants) ListConsentGrants(_ context.Context, subject string) ([]oauth.ConsentGrant, error) {
	out := make([]oauth.ConsentGrant, 0, len(f.grants))
	for clientID, scopes := range f.grants {
		stamp := time.UnixMilli(1700000000000).UTC()
		out = append(out, oauth.ConsentGrant{Subject: subject, ClientID: clientID, Scopes: scopes, GrantedAt: stamp, UpdatedAt: stamp})
	}
	return out, nil
}

func (f *fakeConsentGrants) RevokeConsent(_ context.Context, _ string, clientID string) error {
	if _, ok := f.grants[clientID]; !ok {
		return oauth.ErrConsentInvalid
	}
	delete(f.grants, clientID)
	return nil
}

func TestAccountConsentHTTPBrowserBoundary(t *testing.T) {
	t.Parallel()
	h, _, cookie, csrf := membershipHTTPFixture(t)
	grants := &fakeConsentGrants{grants: map[string][]string{"third-party": {"openid", "profile"}}}
	h.SetConsentGrants(grants)

	list := httptest.NewRecorder()
	h.AccountConsentGrants(list, authCollectionRequest(http.MethodGet, "/auth/v1/account/consent", "", cookie, ""))
	var rows []map[string]any
	if list.Code != http.StatusOK || json.Unmarshal(list.Body.Bytes(), &rows) != nil || len(rows) != 1 || rows[0]["client_id"] != "third-party" {
		t.Fatalf("list status=%d body=%s", list.Code, list.Body.String())
	}

	checks := []struct {
		name    string
		request func() *http.Request
		status  int
	}{
		{"query", func() *http.Request {
			return authCollectionRequest(http.MethodGet, "/auth/v1/account/consent?x=1", "", cookie, "")
		}, http.StatusUnauthorized},
		{"cross-site", func() *http.Request {
			q := authCollectionRequest(http.MethodGet, "/auth/v1/account/consent", "", cookie, "")
			q.Header.Set("Sec-Fetch-Site", "cross-site")
			return q
		}, http.StatusUnauthorized},
		{"get with id", func() *http.Request {
			return authCollectionRequestWithPath(http.MethodGet, "/auth/v1/account/consent/third-party", "", cookie, "", map[string]string{"id": "third-party"})
		}, http.StatusMethodNotAllowed},
		{"delete csrf", func() *http.Request {
			return authCollectionRequestWithPath(http.MethodDelete, "/auth/v1/account/consent/third-party", "", cookie, "", map[string]string{"id": "third-party"})
		}, http.StatusUnauthorized},
		{"delete body", func() *http.Request {
			return authCollectionRequestWithPath(http.MethodDelete, "/auth/v1/account/consent/third-party", "x", cookie, csrf, map[string]string{"id": "third-party"})
		}, http.StatusBadRequest},
		{"unknown revoke", func() *http.Request {
			return authCollectionRequestWithPath(http.MethodDelete, "/auth/v1/account/consent/unknown", "", cookie, csrf, map[string]string{"id": "unknown"})
		}, http.StatusNotFound},
	}
	for _, tc := range checks {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.AccountConsentGrants(w, tc.request())
			if w.Code != tc.status {
				t.Fatalf("status=%d want=%d body=%s", w.Code, tc.status, w.Body.String())
			}
		})
	}

	revoke := httptest.NewRecorder()
	h.AccountConsentGrants(revoke, authCollectionRequestWithPath(http.MethodDelete, "/auth/v1/account/consent/third-party", "", cookie, csrf, map[string]string{"id": "third-party"}))
	if revoke.Code != http.StatusNoContent {
		t.Fatalf("revoke status=%d body=%s", revoke.Code, revoke.Body.String())
	}
	if _, ok := grants.grants["third-party"]; ok {
		t.Fatal("grant was not removed")
	}
	if !errors.Is(grants.RevokeConsent(context.Background(), "owner", "third-party"), oauth.ErrConsentInvalid) {
		t.Fatal("unknown revoke must return ErrConsentInvalid")
	}

	h.SetConsentGrants(nil)
	unavailable := httptest.NewRecorder()
	h.AccountConsentGrants(unavailable, authCollectionRequest(http.MethodGet, "/auth/v1/account/consent", "", cookie, ""))
	if unavailable.Code != http.StatusUnauthorized {
		t.Fatalf("unconfigured status=%d", unavailable.Code)
	}
}
