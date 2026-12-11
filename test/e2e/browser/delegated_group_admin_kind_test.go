package browser

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
)

// TestDelegatedGroupAdminHA checks a group-scoped administrator against all
// three Kind pods. The delegate may change only groups inside its role prefix,
// and removing that role must stop the same live session immediately.
func TestDelegatedGroupAdminHA(t *testing.T) {
	if os.Getenv("GOAUTHY_E2E_DELEGATED_GROUP_HA") != "1" {
		t.Skip("set GOAUTHY_E2E_DELEGATED_GROUP_HA=1 to run delegated group admin HA E2E")
	}
	nodes := strings.Split(os.Getenv("GOAUTHY_E2E_ADMIN_HA_URLS"), ",")
	if len(nodes) != 3 {
		t.Fatal("GOAUTHY_E2E_ADMIN_HA_URLS must contain three URLs")
	}
	for i := range nodes {
		nodes[i] = strings.TrimRight(strings.TrimSpace(nodes[i]), "/")
	}
	adminUser, adminPassword := os.Getenv("GOAUTHY_E2E_BROWSER_USERNAME"), os.Getenv("GOAUTHY_E2E_BROWSER_PASSWORD")
	if adminUser == "" || adminPassword == "" {
		t.Fatal("browser credentials are required")
	}
	admin, adminCSRF := rbacAuthenticatedClient(t, nodes[0], nodes[1], adminUser, adminPassword)
	adminHeaders := rbacMutationHeaders(adminCSRF)
	prefix := "delegated-group-" + randomManagedUIID(t)
	roleName := "goauthy_admin:" + prefix + "/*"
	inside, outside := prefix+"/team", prefix+"/other"
	var entities []struct{ kind, id string }
	var users []string
	t.Cleanup(func() {
		for _, id := range users {
			apiKeyStatus(t, admin, http.MethodDelete, nodes[0]+"/auth/v1/users/"+url.PathEscape(id), nil, adminHeaders, http.StatusNoContent, "delegated HA user cleanup")
		}
		for _, entity := range entities {
			apiKeyStatus(t, admin, http.MethodDelete, nodes[0]+"/auth/v1/"+entity.kind+"/"+url.PathEscape(entity.id), nil, adminHeaders, http.StatusOK, "delegated HA entity cleanup")
		}
	})
	role := rbacCreate(t, admin, nodes[0], "roles", roleName, nil, adminCSRF)
	entities = append(entities, struct{ kind, id string }{"roles", role.ID})
	for _, name := range []string{inside, outside} {
		group := rbacCreate(t, admin, nodes[0], "groups", name, nil, adminCSRF)
		entities = append(entities, struct{ kind, id string }{"groups", group.ID})
	}
	createUser := func(email string, roles, groups []string) string {
		r := do(t, admin, http.MethodPost, nodes[0]+"/auth/v1/users", apiKeyJSON(t, map[string]any{"email": email, "language": "en", "roles": roles, "groups": groups}), adminHeaders)
		body, _ := io.ReadAll(r.Body)
		r.Body.Close()
		var detail createdUserDetail
		if r.StatusCode != http.StatusOK || json.Unmarshal(body, &detail) != nil || detail.ID == "" {
			t.Fatalf("create %s status=%d body=%s", email, r.StatusCode, body)
		}
		users = append(users, detail.ID)
		return detail.ID
	}
	targetID := createUser("target-"+prefix+"@goauthy.e2e", []string{}, []string{inside})
	delegateEmail := "delegate-" + prefix + "@goauthy.e2e"
	delegateID := createUser(delegateEmail, []string{}, []string{})
	apiKeyStatus(t, admin, http.MethodPut, nodes[0]+"/auth/v1/users/"+delegateID, apiKeyJSON(t, map[string]any{
		"email": delegateEmail, "given_name": "Delegated", "roles": []string{roleName}, "groups": []string{},
		"enabled": true, "email_verified": true, "password": updateUserPassword,
	}), adminHeaders, http.StatusOK, "delegate initialization")
	delegate, delegateCSRF := rbacAuthenticatedClient(t, nodes[0], nodes[1], delegateEmail, updateUserPassword)
	delegateHeaders := rbacMutationHeaders(delegateCSRF)
	patchGroups := func(base string, groups []string, want int) map[string][]string {
		put := []map[string]any{}
		if groups != nil {
			put = append(put, map[string]any{"key": "groups", "value": groups})
		}
		body, _ := json.Marshal(map[string]any{"put": put, "del": []string{}})
		r := do(t, delegate, http.MethodPatch, base+"/auth/v1/users/"+url.PathEscape(targetID), bytes.NewReader(body), delegateHeaders)
		payload, _ := io.ReadAll(io.LimitReader(r.Body, 8<<10))
		r.Body.Close()
		if r.StatusCode != want {
			t.Fatalf("patch %s status=%d want=%d body=%s", base, r.StatusCode, want, payload)
		}
		var membership struct {
			Roles, Groups []string
		}
		if want == http.StatusOK && json.Unmarshal(payload, &membership) != nil {
			t.Fatalf("decode membership: %s", payload)
		}
		return map[string][]string{"roles": membership.Roles, "groups": membership.Groups}
	}
	// The delegate moves the target between two groups inside its prefix, on
	// different pods, and every pod must return the committed membership.
	for i, base := range nodes {
		want := []string{outside}
		if i%2 == 1 {
			want = []string{inside}
		}
		patchGroups(base, want, http.StatusOK)
		for _, readBase := range nodes {
			got := patchGroups(readBase, nil, http.StatusOK)
			if !reflect.DeepEqual(got["groups"], want) {
				t.Fatalf("pod %s groups=%v want=%v", readBase, got["groups"], want)
			}
		}
	}
	// A group outside the role prefix is denied on every pod.
	for _, base := range nodes {
		patchGroups(base, []string{"outside/team"}, http.StatusUnauthorized)
	}
	// Removing the delegated role takes effect for the delegate's live session.
	apiKeyStatus(t, admin, http.MethodPut, nodes[0]+"/auth/v1/users/"+delegateID, apiKeyJSON(t, map[string]any{
		"email": delegateEmail, "given_name": "Delegated", "roles": []string{}, "groups": []string{},
		"enabled": true, "email_verified": true,
	}), adminHeaders, http.StatusOK, "remove delegated role")
	for _, base := range nodes {
		patchGroups(base, []string{inside}, http.StatusUnauthorized)
	}
}
