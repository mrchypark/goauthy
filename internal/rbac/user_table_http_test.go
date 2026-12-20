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
)

func TestUserTableRBACHTTPCRUDMembershipAndGlobalIsolation(t *testing.T) {
	h, store, cookie, csrf := membershipHTTPFixture(t)
	login := logincollection.NewStore(store.db)
	if err := h.BindLoginCollections(login); err != nil {
		t.Fatal(err)
	}
	create := authCollectionRequest(http.MethodPost, "/auth/v1/user-tables", `{"id":"members","name":"Members","identifier":"email","registration_enabled":false,"auth_methods":["password"],"provider_ids":[],"fields":[]}`, cookie, csrf)
	created := httptest.NewRecorder()
	h.LoginCollections(created, create)
	if created.Code != http.StatusCreated {
		t.Fatalf("table create=%d body=%s", created.Code, created.Body.String())
	}
	user, err := login.CreateUser(t.Context(), "members", logincollection.AdminUserInput{Identifier: "member@example.test", Password: "X7!cobalt-river"}, allowTableRBAC)
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]string{"collection_id": "members", "user_id": user.ID}
	noMembershipCSRF := authCollectionRequestWithPath(http.MethodPatch, "/auth/v1/user-tables/members/users/"+user.ID+"/memberships", `{"roles":[]}`, cookie, "", paths)
	noMembershipCSRFRes := httptest.NewRecorder()
	h.UserTableMembership(noMembershipCSRFRes, noMembershipCSRF)
	if noMembershipCSRFRes.Code != http.StatusUnauthorized {
		t.Fatalf("membership missing csrf=%d", noMembershipCSRFRes.Code)
	}
	duplicateMembershipCSRF := authCollectionRequestWithPath(http.MethodPatch, "/auth/v1/user-tables/members/users/"+user.ID+"/memberships", `{"roles":[]}`, cookie, csrf, paths)
	duplicateMembershipCSRF.Header.Add("X-CSRF-Token", csrf)
	duplicateMembershipCSRFRes := httptest.NewRecorder()
	h.UserTableMembership(duplicateMembershipCSRFRes, duplicateMembershipCSRF)
	if duplicateMembershipCSRFRes.Code != http.StatusUnauthorized {
		t.Fatalf("membership duplicate csrf=%d", duplicateMembershipCSRFRes.Code)
	}
	noCSRF := authCollectionRequestWithPath(http.MethodPost, "/auth/v1/user-tables/members/roles", `{"role":"viewer"}`, cookie, "", paths)
	denied := httptest.NewRecorder()
	h.UserTableRoles(denied, noCSRF)
	if denied.Code != http.StatusUnauthorized {
		t.Fatalf("missing csrf=%d", denied.Code)
	}
	roleReq := authCollectionRequestWithPath(http.MethodPost, "/auth/v1/user-tables/members/roles", `{"role":"viewer"}`, cookie, csrf, paths)
	roleRes := httptest.NewRecorder()
	h.UserTableRoles(roleRes, roleReq)
	var role userTableEntityResponse
	if roleRes.Code != http.StatusOK || json.Unmarshal(roleRes.Body.Bytes(), &role) != nil || role.Name != "viewer" || role.Revision != 1 {
		t.Fatalf("role=%d %#v %s", roleRes.Code, role, roleRes.Body.String())
	}
	groupReq := authCollectionRequestWithPath(http.MethodPost, "/auth/v1/user-tables/members/groups", `{"group":"team/a"}`, cookie, csrf, paths)
	groupRes := httptest.NewRecorder()
	h.UserTableGroups(groupRes, groupReq)
	var group userTableEntityResponse
	if groupRes.Code != http.StatusOK || json.Unmarshal(groupRes.Body.Bytes(), &group) != nil {
		t.Fatalf("group=%d %s", groupRes.Code, groupRes.Body.String())
	}
	membershipReq := authCollectionRequestWithPath(http.MethodPatch, "/auth/v1/user-tables/members/users/"+user.ID+"/memberships", `{"roles":["viewer"],"groups":["team/a"]}`, cookie, csrf, paths)
	membershipRes := httptest.NewRecorder()
	h.UserTableMembership(membershipRes, membershipReq)
	if membershipRes.Code != http.StatusOK || !strings.Contains(membershipRes.Body.String(), `"revision":2`) {
		t.Fatalf("membership=%d %s", membershipRes.Code, membershipRes.Body.String())
	}
	paths["id"] = role.ID
	noIfMatchReq := authCollectionRequestWithPath(http.MethodPut, "/auth/v1/user-tables/members/roles/"+role.ID, `{"role":"writer"}`, cookie, csrf, paths)
	noIfMatchRes := httptest.NewRecorder()
	h.UserTableRole(noIfMatchRes, noIfMatchReq)
	if noIfMatchRes.Code != http.StatusPreconditionRequired {
		t.Fatalf("rename missing If-Match=%d body=%s", noIfMatchRes.Code, noIfMatchRes.Body.String())
	}
	renameReq := authCollectionRequestWithPath(http.MethodPut, "/auth/v1/user-tables/members/roles/"+role.ID, `{"role":"writer"}`, cookie, csrf, paths)
	renameReq.Header.Set("If-Match", `"1"`)
	renameRes := httptest.NewRecorder()
	h.UserTableRole(renameRes, renameReq)
	if renameRes.Code != http.StatusOK || !strings.Contains(renameRes.Body.String(), `"revision":2`) {
		t.Fatalf("rename=%d %s", renameRes.Code, renameRes.Body.String())
	}
	staleReq := authCollectionRequestWithPath(http.MethodPut, "/auth/v1/user-tables/members/roles/"+role.ID, `{"role":"stale"}`, cookie, csrf, paths)
	staleReq.Header.Set("If-Match", `"1"`)
	staleRes := httptest.NewRecorder()
	h.UserTableRole(staleRes, staleReq)
	if staleRes.Code != http.StatusConflict {
		t.Fatalf("rename stale If-Match=%d body=%s", staleRes.Code, staleRes.Body.String())
	}
	readReq := authCollectionRequestWithPath(http.MethodGet, "/auth/v1/user-tables/members/users/"+user.ID+"/memberships", "", cookie, "", paths)
	readRes := httptest.NewRecorder()
	h.UserTableMembership(readRes, readReq)
	if readRes.Code != http.StatusOK || !strings.Contains(readRes.Body.String(), `"roles":["writer"]`) || !strings.Contains(readRes.Body.String(), `"revision":3`) {
		t.Fatalf("read=%d %s", readRes.Code, readRes.Body.String())
	}
	paths["id"] = group.ID
	deleteReq := authCollectionRequestWithPath(http.MethodDelete, "/auth/v1/user-tables/members/groups/"+group.ID, "", cookie, csrf, paths)
	deleteReq.Header.Set("If-Match", `"1"`)
	deleteRes := httptest.NewRecorder()
	h.UserTableGroup(deleteRes, deleteReq)
	if deleteRes.Code != http.StatusOK {
		t.Fatalf("group delete=%d %s", deleteRes.Code, deleteRes.Body.String())
	}
	readRes = httptest.NewRecorder()
	h.UserTableMembership(readRes, readReq)
	if readRes.Code != http.StatusOK || strings.Contains(readRes.Body.String(), `"team/a"`) || !strings.Contains(readRes.Body.String(), `"revision":4`) {
		t.Fatalf("read after group delete=%d %s", readRes.Code, readRes.Body.String())
	}
	adminRole, err := store.CreateUserTableRole(t.Context(), "members", AdminRole, nil, allowTableRBAC)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PatchUserTablePrincipal(t.Context(), "members", user.ID, []string{"writer", adminRole.Name}, nil, true, false, allowTableRBAC); err != nil {
		t.Fatal(err)
	}
	insertActive(t, store.db, user.ID)
	issued, err := h.browser.CreateSession(t.Context(), user.ID, "pwd", time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC), "")
	if err != nil {
		t.Fatal(err)
	}
	serviceCookie, err := browser.SessionCookie(h.issuer, issued.Token, issued.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	global := httptest.NewRequest(http.MethodGet, "/auth/v1/roles", nil)
	global.AddCookie(serviceCookie)
	globalRes := httptest.NewRecorder()
	h.Roles(globalRes, global)
	if globalRes.Code != http.StatusUnauthorized {
		t.Fatalf("service goauthy_admin elevated global API: %d", globalRes.Code)
	}
	serviceTableRequest := httptest.NewRequest(http.MethodGet, "/auth/v1/user-tables/members/roles", nil)
	serviceTableRequest.SetPathValue("collection_id", "members")
	serviceTableRequest.AddCookie(serviceCookie)
	serviceTableResponse := httptest.NewRecorder()
	h.UserTableRoles(serviceTableResponse, serviceTableRequest)
	if serviceTableResponse.Code != http.StatusUnauthorized {
		t.Fatalf("service table role elevated table admin API: %d", serviceTableResponse.Code)
	}
}
