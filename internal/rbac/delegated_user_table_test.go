package rbac

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/logincollection"
	"github.com/mrchypark/rhiza"
)

func TestDelegatedUserTableAdminIsolationAndDeletionCleanup(t *testing.T) {
	h, store, globalCookie, globalCSRF := membershipHTTPFixture(t)
	login := logincollection.NewStore(store.db)
	if err := h.BindLoginCollections(login); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()

	// Create two tables: alpha and beta.
	for _, spec := range []string{
		`{"id":"alpha","name":"Alpha","identifier":"email","registration_enabled":false,"auth_methods":["password"],"provider_ids":[],"fields":[]}`,
		`{"id":"beta","name":"Beta","identifier":"email","registration_enabled":false,"auth_methods":["password"],"provider_ids":[],"fields":[]}`,
	} {
		rec := httptest.NewRecorder()
		h.LoginCollections(rec, authCollectionRequest(http.MethodPost, "/auth/v1/user-tables", spec, globalCookie, globalCSRF))
		if rec.Code != http.StatusCreated {
			t.Fatalf("create table=%d body=%s", rec.Code, rec.Body.String())
		}
	}

	// Create delegated _admin user with goauthy_admin:user_table:alpha ONLY.
	delegatedSub := "delegated-alpha-admin"
	insertActive(t, store.db, delegatedSub)
	delegatedRole, err := store.CreateRole(ctx, "admin", UserTableAdminRole("alpha"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PatchPrincipal(ctx, "admin", delegatedSub, []string{delegatedRole.Name}, nil, true, false); err != nil {
		t.Fatal(err)
	}
	issued, err := h.browser.CreateSession(ctx, delegatedSub, "pwd", time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC), "")
	if err != nil {
		t.Fatal(err)
	}
	dCookie, err := browser.SessionCookie(h.issuer, issued.Token, issued.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	dCSRF, err := browser.DeriveCSRFToken(issued.Token)
	if err != nil {
		t.Fatal(err)
	}

	// 1. GET /auth/v1/user-tables returns ONLY alpha (not beta).
	listRec := httptest.NewRecorder()
	h.LoginCollections(listRec, authCollectionRequest(http.MethodGet, "/auth/v1/user-tables", "", dCookie, ""))
	if listRec.Code != http.StatusOK {
		t.Fatalf("delegated list=%d body=%s", listRec.Code, listRec.Body.String())
	}
	var defs []logincollection.Definition
	if err := json.Unmarshal(listRec.Body.Bytes(), &defs); err != nil || len(defs) != 1 || defs[0].ID != "alpha" {
		t.Fatalf("expected only alpha, got %s err=%v", listRec.Body.String(), err)
	}

	// 2. GET alpha allowed, GET beta denied.
	getAlpha := httptest.NewRecorder()
	h.LoginCollection(getAlpha, authCollectionRequestWithPath(http.MethodGet, "/auth/v1/user-tables/alpha", "", dCookie, "", map[string]string{"collection_id": "alpha"}))
	if getAlpha.Code != http.StatusOK {
		t.Fatalf("delegated GET alpha=%d", getAlpha.Code)
	}
	getBeta := httptest.NewRecorder()
	h.LoginCollection(getBeta, authCollectionRequestWithPath(http.MethodGet, "/auth/v1/user-tables/beta", "", dCookie, "", map[string]string{"collection_id": "beta"}))
	if getBeta.Code != http.StatusUnauthorized {
		t.Fatalf("delegated GET beta expected 401, got %d", getBeta.Code)
	}

	// 3. Global-only mutations (create table, update/delete definition) denied.
	createRec := httptest.NewRecorder()
	h.LoginCollections(createRec, authCollectionRequest(http.MethodPost, "/auth/v1/user-tables", `{"id":"gamma","name":"Gamma","identifier":"email","registration_enabled":false,"auth_methods":["password"],"provider_ids":[],"fields":[]}`, dCookie, dCSRF))
	if createRec.Code != http.StatusUnauthorized {
		t.Fatalf("delegated create table expected 401, got %d", createRec.Code)
	}
	updateAlphaReq := authCollectionRequestWithPath(http.MethodPut, "/auth/v1/user-tables/alpha", `{"name":"Hijacked","identifier":"email","registration_enabled":false,"auth_methods":["password"],"provider_ids":[],"fields":[]}`, dCookie, dCSRF, map[string]string{"collection_id": "alpha"})
	updateAlphaReq.Header.Set("If-Match", `"1"`)
	updateAlphaRec := httptest.NewRecorder()
	h.LoginCollection(updateAlphaRec, updateAlphaReq)
	if updateAlphaRec.Code != http.StatusUnauthorized {
		t.Fatalf("delegated PUT definition expected 401, got %d", updateAlphaRec.Code)
	}

	// 4. Delegated admin CAN manage roles on alpha, CANNOT manage roles on beta.
	alphaRoleRec := httptest.NewRecorder()
	h.UserTableRoles(alphaRoleRec, authCollectionRequestWithPath(http.MethodPost, "/auth/v1/user-tables/alpha/roles", `{"role":"editor"}`, dCookie, dCSRF, map[string]string{"collection_id": "alpha"}))
	if alphaRoleRec.Code != http.StatusOK || !strings.Contains(alphaRoleRec.Body.String(), `"editor"`) {
		t.Fatalf("delegated create alpha role=%d body=%s", alphaRoleRec.Code, alphaRoleRec.Body.String())
	}
	betaRoleRec := httptest.NewRecorder()
	h.UserTableRoles(betaRoleRec, authCollectionRequestWithPath(http.MethodPost, "/auth/v1/user-tables/beta/roles", `{"role":"editor"}`, dCookie, dCSRF, map[string]string{"collection_id": "beta"}))
	if betaRoleRec.Code != http.StatusUnauthorized {
		t.Fatalf("delegated create beta role expected 401, got %d", betaRoleRec.Code)
	}

	// 5. Deleting alpha cleans up goauthy_admin:user_table:alpha so recreating alpha does NOT inherit access.
	delAlphaReq := authCollectionRequestWithPath(http.MethodDelete, "/auth/v1/user-tables/alpha", "", globalCookie, globalCSRF, map[string]string{"collection_id": "alpha"})
	delAlphaReq.Header.Set("If-Match", `"1"`)
	delAlphaRec := httptest.NewRecorder()
	h.LoginCollection(delAlphaRec, delAlphaReq)
	if delAlphaRec.Code != http.StatusNoContent {
		t.Fatalf("global delete alpha=%d body=%s", delAlphaRec.Code, delAlphaRec.Body.String())
	}
	recreateRec := httptest.NewRecorder()
	h.LoginCollections(recreateRec, authCollectionRequest(http.MethodPost, "/auth/v1/user-tables", `{"id":"alpha","name":"Alpha New","identifier":"email","registration_enabled":false,"auth_methods":["password"],"provider_ids":[],"fields":[]}`, globalCookie, globalCSRF))
	if recreateRec.Code != http.StatusCreated {
		t.Fatalf("recreate alpha=%d body=%s", recreateRec.Code, recreateRec.Body.String())
	}
	afterRecreate := httptest.NewRecorder()
	h.LoginCollection(afterRecreate, authCollectionRequestWithPath(http.MethodGet, "/auth/v1/user-tables/alpha", "", dCookie, "", map[string]string{"collection_id": "alpha"}))
	if afterRecreate.Code != http.StatusUnauthorized {
		t.Fatalf("old delegated admin inherited recreated alpha: %d", afterRecreate.Code)
	}

	// 6. Disabling delegated admin revokes access immediately.
	betaRole, err := store.CreateRole(ctx, "admin", UserTableAdminRole("beta"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PatchPrincipal(ctx, "admin", delegatedSub, []string{betaRole.Name}, nil, true, false); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.Execute(ctx, rhiza.ExecuteRequest{RequestID: "disable-delegated-admin", SQL: `UPDATE identity_users SET disabled=1 WHERE subject=?`, Args: []any{delegatedSub}}); err != nil {
		t.Fatal(err)
	}
	disabledRec := httptest.NewRecorder()
	h.LoginCollection(disabledRec, authCollectionRequestWithPath(http.MethodGet, "/auth/v1/user-tables/beta", "", dCookie, "", map[string]string{"collection_id": "beta"}))
	if disabledRec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled delegated admin allowed: %d", disabledRec.Code)
	}
}
