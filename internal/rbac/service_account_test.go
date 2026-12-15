package rbac

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mrchypark/goauthy/internal/clients"
)

func TestDedicatedServiceAccountAdminHTTP(t *testing.T) {
	h, store, cookie, csrf := membershipHTTPFixture(t)
	h.BindClients(managedHTTPStore(t, store))
	const policy = `"confidential":true,"redirect_uris":[],"scopes":["goauthy.read"],"default_scopes":["goauthy.read"],"enabled_flows":["client_credentials"],"audience":["https://api.example.org"],"default_aud":["https://api.example.org"]}`
	w := httptest.NewRecorder()
	h.Clients(w, managedRequest(http.MethodPost, "/auth/v1/clients", `{"id":"worker","service_account":true,`+policy, cookie, csrf, ""))
	var c clients.Client
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &c) != nil || !c.ServiceAccount || c.UserTableID != "" {
		t.Fatalf("create status=%d service=%v", w.Code, c.ServiceAccount)
	}
	w = httptest.NewRecorder()
	h.Client(w, managedRequest(http.MethodPut, "/auth/v1/clients/worker", `{"enabled":true,"service_account":false,`+policy, cookie, csrf, `"1"`))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("type change status=%d", w.Code)
	}
}
