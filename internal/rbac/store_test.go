package rbac

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/apikey"
	"github.com/mrchypark/goauthy/internal/scim"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func TestAPIKeyRoleMutationUsesCurrentRightAndGuard(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	keys, err := apikey.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	store.BindAPIKeys(keys)
	_, token, err := keys.Create(ctx, nil, apikey.Request{Name: "roles-writer", Access: []apikey.Access{{Group: "Roles", AccessRights: []apikey.Right{apikey.Create}}}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := keys.Authenticate(ctx, "API-Key "+token)
	if err != nil {
		t.Fatal(err)
	}
	created, err := store.CreateRoleAPIKey(ctx, p, "reader", nil)
	if err != nil || created.Name != "reader" {
		t.Fatalf("create=%+v err=%v", created, err)
	}
	if _, err := store.CreateGroupAPIKey(ctx, p, "team/a", nil); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong group=%v", err)
	}
	rows, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT COUNT(*) FROM api_key_mutation_guards`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || rows.Rows[0][0] != int64(0) {
		t.Fatalf("guards=%#v err=%v", rows.Rows, err)
	}
}

func TestAPIKeyUserMembershipMutationUsesCurrentRightAndGuard(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	insertActive(t, db, "member")
	keys, err := apikey.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	store.BindAPIKeys(keys)
	_, token, err := keys.Create(ctx, nil, apikey.Request{Name: "membership-writer", Access: []apikey.Access{
		{Group: "Roles", AccessRights: []apikey.Right{apikey.Create}},
		{Group: "Users", AccessRights: []apikey.Right{apikey.Update}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	key, err := keys.Authenticate(ctx, "API-Key "+token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateRoleAPIKey(ctx, key, "viewer", nil); err != nil {
		t.Fatal(err)
	}
	principal, err := store.PatchPrincipalAPIKey(ctx, key, "member", []string{"viewer"}, nil, true, false)
	if err != nil || principal.Revision != 2 || !equalNames(principal.Roles, []string{"viewer"}) {
		t.Fatalf("api membership=%+v err=%v", principal, err)
	}
}

func TestCRUDUsesCurrentAdminAndCanonicalMetadata(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	insertActive(t, db, "admin")
	if _, err := store.EnsureBootstrapPrincipal(ctx, "admin", []string{AdminRole}, nil); err != nil {
		t.Fatal(err)
	}
	created, err := store.CreateRole(ctx, "admin", "reader", json.RawMessage(`{"z":1,"a":true}`))
	if err != nil || created.ID == "" || string(created.Meta) != `{"a":true,"z":1}` || created.Revision != 1 {
		t.Fatalf("create=%+v err=%v", created, err)
	}
	updated, err := store.UpdateRole(ctx, "admin", created.ID, created.Revision, "reader.v2", json.RawMessage(`{"x":[2,1]}`))
	if err != nil || updated.Revision != 2 || updated.Name != "reader.v2" {
		t.Fatalf("update=%+v err=%v", updated, err)
	}
	if _, err := store.UpdateRole(ctx, "admin", created.ID, created.Revision, "reader.v2", json.RawMessage(`{"x":[1,2]}`)); !errors.Is(err, ErrConflict) {
		t.Fatalf("same CAS different metadata=%v", err)
	}
	current, err := store.GetRole(ctx, created.ID)
	if err != nil || current.Revision != updated.Revision || string(current.Meta) != `{"x":[2,1]}` {
		t.Fatalf("metadata conflict changed state=%+v err=%v", current, err)
	}
	if _, err := store.UpdateRole(ctx, "admin", created.ID, 1, "reader.v3", nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale update=%v", err)
	}
	if _, err := store.UpdateRole(ctx, "admin", created.ID, updated.Revision, AdminRole, nil); err != nil && !errors.Is(err, ErrConflict) {
		t.Fatalf("reserved name conflict=%v", err)
	}
	if _, err := store.CreateRole(ctx, "admin", AdminRole, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("reserved create=%v", err)
	}
}

func TestGroupNameUsesCanonicalASCIIGrammar(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"team/a", "ops:blue", "a*"} {
		if err := ValidateGroupName(name); err != nil {
			t.Fatalf("valid group %q: %v", name, err)
		}
	}
	for _, name := range []string{"a", "team space", "team\tspace", "team\nspace", "team\\space", "팀/a", "team.a"} {
		if err := ValidateGroupName(name); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid group %q: %v", name, err)
		}
	}
}

func TestBootstrapClientLoginRestrictionCASAndAdminGuard(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	insertActive(t, db, "admin")
	if _, err := store.EnsureBootstrapPrincipal(ctx, "admin", nil, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := store.GetBootstrapClientLoginRestriction(ctx, "bootstrap-client"); err != nil || got.Revision != 0 || got.RestrictGroupPrefix != nil {
		t.Fatalf("unrestricted=%+v err=%v", got, err)
	}
	prefix := "team/a"
	created, err := store.UpdateBootstrapClientLoginRestriction(ctx, "admin", "bootstrap-client", 0, &prefix)
	if err != nil || created.Revision != 1 || created.RestrictGroupPrefix == nil || *created.RestrictGroupPrefix != prefix {
		t.Fatalf("create=%+v err=%v", created, err)
	}
	if retried, err := store.UpdateBootstrapClientLoginRestriction(ctx, "admin", "bootstrap-client", 0, &prefix); err != nil || retried.Revision != created.Revision {
		t.Fatalf("idempotent retry=%+v err=%v", retried, err)
	}
	if _, err := store.UpdateBootstrapClientLoginRestriction(ctx, "admin", "bootstrap-client", 0, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale create=%v", err)
	}
	updated, err := store.UpdateBootstrapClientLoginRestriction(ctx, "admin", "bootstrap-client", 1, nil)
	if err != nil || updated.Revision != 2 || updated.RestrictGroupPrefix != nil {
		t.Fatalf("clear=%+v err=%v", updated, err)
	}
	if _, err := store.UpdateBootstrapClientLoginRestriction(ctx, "admin", "bootstrap-client", 1, &prefix); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale update=%v", err)
	}
	adminID := roleByName(t, db, AdminRole)
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "restriction-revoke-admin", SQL: `DELETE FROM rbac_user_roles WHERE subject=? AND role_id=?`, Args: []any{"admin", adminID}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateBootstrapClientLoginRestriction(ctx, "admin", "bootstrap-client", 2, &prefix); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked update=%v", err)
	}
}

func TestAPIKeyBootstrapClientLoginRestrictionMutation(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	keys, err := apikey.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	store.BindAPIKeys(keys)
	_, token, err := keys.Create(ctx, nil, apikey.Request{Name: "client-policy-writer", Access: []apikey.Access{{Group: "Clients", AccessRights: []apikey.Right{apikey.Update}}}})
	if err != nil {
		t.Fatal(err)
	}
	key, err := keys.Authenticate(ctx, "API-Key "+token)
	if err != nil {
		t.Fatal(err)
	}
	prefix := "team/a"
	policy, err := store.UpdateBootstrapClientLoginRestrictionAPIKey(ctx, key, "bootstrap-client", 0, &prefix)
	if err != nil || policy.Revision != 1 || policy.RestrictGroupPrefix == nil || *policy.RestrictGroupPrefix != prefix {
		t.Fatalf("api restriction=%+v err=%v", policy, err)
	}
}

func TestLoginRestrictionFailedGuardUsesNewAttemptIDOnRetry(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	insertActive(t, db, "admin")
	if _, err := store.EnsureBootstrapPrincipal(ctx, "admin", nil, nil); err != nil {
		t.Fatal(err)
	}
	prefix := "team/a"
	store.beforeLoginRestrictionExecute = func() {
		if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "restriction-disable-before-attempt", SQL: `UPDATE identity_users SET disabled=1 WHERE subject='admin'`}); err != nil {
			t.Errorf("disable actor: %v", err)
		}
	}
	if _, err := store.UpdateBootstrapClientLoginRestriction(ctx, "admin", "bootstrap-client", 0, &prefix); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("guarded attempt=%v", err)
	}
	store.beforeLoginRestrictionExecute = nil
	if got, err := store.GetBootstrapClientLoginRestriction(ctx, "bootstrap-client"); err != nil || got.Revision != 0 {
		t.Fatalf("failed attempt changed policy=%+v err=%v", got, err)
	}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "restriction-enable-before-retry", SQL: `UPDATE identity_users SET disabled=0 WHERE subject='admin'`}); err != nil {
		t.Fatal(err)
	}
	got, err := store.UpdateBootstrapClientLoginRestriction(ctx, "admin", "bootstrap-client", 0, &prefix)
	if err != nil || got.Revision != 1 || got.RestrictGroupPrefix == nil || *got.RestrictGroupPrefix != prefix {
		t.Fatalf("retry policy=%+v err=%v", got, err)
	}
}

func TestValidateGroupPrefixUsesUpstreamGrammarWithoutTrimming(t *testing.T) {
	t.Parallel()
	for _, prefix := range []string{"team/a", " team", "team\tblue", "a*"} {
		if err := ValidateGroupPrefix(prefix); err != nil {
			t.Fatalf("valid prefix %q: %v", prefix, err)
		}
	}
	for _, prefix := range []string{"a", "team\\a", "팀/a", strings.Repeat("a", 65)} {
		if err := ValidateGroupPrefix(prefix); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid prefix %q: %v", prefix, err)
		}
	}
}

func TestRenameAndDeleteBumpAffectedPrincipalVersions(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	insertActive(t, db, "admin")
	insertActive(t, db, "member")
	if _, err := store.EnsureBootstrapPrincipal(ctx, "admin", nil, nil); err != nil {
		t.Fatal(err)
	}
	group, err := store.CreateGroup(ctx, "admin", "team/a", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "rbac-member-group", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO rbac_principal_versions (subject,revision,updated_at_unix_ms) VALUES (?,1,1)`, Args: []any{"member"}},
		{SQL: `INSERT INTO rbac_user_groups (subject,group_id,granted_at_unix_ms) VALUES (?, ?, 1)`, Args: []any{"member", group.ID}},
	}}); err != nil {
		t.Fatal(err)
	}
	metadataUpdated, err := store.UpdateGroup(ctx, "admin", group.ID, group.Revision, "team/a", json.RawMessage(`{"source":"test"}`))
	if err != nil {
		t.Fatal(err)
	}
	count(t, db, `SELECT revision FROM rbac_principal_versions WHERE subject=?`, "member", 1)
	updated, err := store.UpdateGroup(ctx, "admin", group.ID, metadataUpdated.Revision, "team/b", metadataUpdated.Meta)
	if err != nil {
		t.Fatal(err)
	}
	count(t, db, `SELECT revision FROM rbac_principal_versions WHERE subject=?`, "member", 2)
	if err := store.DeleteGroup(ctx, "admin", group.ID, updated.Revision); err != nil {
		t.Fatal(err)
	}
	count(t, db, `SELECT revision FROM rbac_principal_versions WHERE subject=?`, "member", 3)
	count(t, db, `SELECT COUNT(*) FROM rbac_user_groups WHERE group_id=?`, group.ID, 0)
}

func TestMutationRechecksActorAndDeleteCascades(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	insertActive(t, db, "admin")
	insertActive(t, db, "other")
	if _, err := store.EnsureBootstrapPrincipal(ctx, "admin", nil, nil); err != nil {
		t.Fatal(err)
	}
	role, err := store.CreateRole(ctx, "admin", "viewer", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "rbac-test-membership", Statements: []rhiza.SQLStatement{{SQL: `INSERT INTO rbac_principal_versions (subject,revision,updated_at_unix_ms) VALUES (?,1,1)`, Args: []any{"other"}}, {SQL: `INSERT INTO rbac_user_roles (subject,role_id,granted_at_unix_ms) VALUES (?, ?, 1)`, Args: []any{"other", role.ID}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateGroup(ctx, "other", "team/a", nil); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("non-admin mutation=%v", err)
	}
	if err := store.DeleteRole(ctx, "admin", role.ID, role.Revision); err != nil {
		t.Fatal(err)
	}
	count(t, db, `SELECT COUNT(*) FROM rbac_user_roles WHERE role_id=?`, role.ID, 0)
	count(t, db, `SELECT revision FROM rbac_principal_versions WHERE subject=?`, "other", 2)
	if _, err := store.GetRole(ctx, role.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted role=%v", err)
	}
	admin, err := store.GetRole(ctx, roleByName(t, db, AdminRole))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteRole(ctx, "admin", admin.ID, admin.Revision); !errors.Is(err, ErrReserved) {
		t.Fatalf("delete reserved=%v", err)
	}
}

func TestRevokedAdminCannotMutate(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	insertActive(t, db, "admin")
	if _, err := store.EnsureBootstrapPrincipal(ctx, "admin", nil, nil); err != nil {
		t.Fatal(err)
	}
	role, err := store.CreateRole(ctx, "admin", "viewer", nil)
	if err != nil {
		t.Fatal(err)
	}
	adminID := roleByName(t, db, AdminRole)
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "rbac-revoke-admin", SQL: `DELETE FROM rbac_user_roles WHERE subject=? AND role_id=?`, Args: []any{"admin", adminID}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateGroup(ctx, "admin", "team/a", nil); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked create=%v", err)
	}
	if _, err := store.UpdateRole(ctx, "admin", role.ID, role.Revision, "viewer-v2", nil); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked update=%v", err)
	}
	current, err := store.GetRole(ctx, role.ID)
	if err != nil || current.Revision != role.Revision || current.Name != role.Name {
		t.Fatalf("revoked update changed state=%+v err=%v", current, err)
	}
	count(t, db, `SELECT COUNT(*) FROM rbac_groups WHERE ?=0`, int64(0), int64(0))
}

func TestGuardedReadsHideEntitiesAfterAdminRevocation(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	insertActive(t, db, "admin")
	if _, err := store.EnsureBootstrapPrincipal(ctx, "admin", nil, nil); err != nil {
		t.Fatal(err)
	}
	role, err := store.CreateRole(ctx, "admin", "viewer", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "rbac-revoke-read-admin", SQL: `DELETE FROM rbac_user_roles WHERE subject=? AND role_id=?`, Args: []any{"admin", roleByName(t, db, AdminRole)}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ListRolesForAdmin(ctx, "admin"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("list after revoke=%v", err)
	}
	if _, err := store.GetRoleForAdmin(ctx, "admin", role.ID); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("existing lookup after revoke=%v", err)
	}
	if _, err := store.GetRoleForAdmin(ctx, "admin", "missing"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("missing lookup after revoke=%v", err)
	}
}

func TestBootstrapInactiveLeavesNoStateAndConcurrentSeedReconciles(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	if _, err := store.EnsureBootstrapPrincipal(ctx, "missing", []string{"viewer"}, []string{"team/a"}); !errors.Is(err, ErrInactiveSubject) {
		t.Fatalf("inactive=%v", err)
	}
	count(t, db, `SELECT COUNT(*) FROM rbac_roles WHERE ?=0`, int64(0), int64(0))
	count(t, db, `SELECT COUNT(*) FROM rbac_groups WHERE ?=0`, int64(0), int64(0))
	insertActive(t, db, "admin")
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := store.EnsureBootstrapPrincipal(ctx, "admin", []string{"viewer"}, []string{"team/a"})
			results <- err
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	replica := NewStore(db)
	replica.now = func() time.Time { return time.UnixMilli(9_999_999_999_999).UTC() }
	replica.random = func([]byte) (int, error) { return 0, errors.New("bootstrap must not use randomness") }
	if _, err := replica.EnsureBootstrapPrincipal(ctx, "admin", []string{"viewer"}, []string{"team/a"}); err != nil {
		t.Fatalf("replica bootstrap was not byte-deterministic: %v", err)
	}
	principal, err := store.ResolvePrincipal(ctx, "admin")
	if err != nil || len(principal.Roles) != 2 || len(principal.Groups) != 1 {
		t.Fatalf("principal=%+v err=%v", principal, err)
	}
	count(t, db, `SELECT COUNT(*) FROM rbac_roles WHERE ?=0`, int64(0), int64(2))
	count(t, db, `SELECT COUNT(*) FROM rbac_groups WHERE ?=0`, int64(0), int64(1))
}

func TestResolveFailsClosedAtMembershipBound(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	insertActive(t, db, "admin")
	if _, err := store.EnsureBootstrapPrincipal(ctx, "admin", nil, nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 65; i++ {
		name := fmtName(i)
		id := fmtName(i + 100)
		if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "rbac-bound-" + id, Statements: []rhiza.SQLStatement{{SQL: `INSERT INTO rbac_roles (id,name,revision,created_at_unix_ms,updated_at_unix_ms) VALUES (?, ?, 1, 1, 1)`, Args: []any{id, name}}, {SQL: `INSERT INTO rbac_user_roles (subject,role_id,granted_at_unix_ms) VALUES (?, ?, 1)`, Args: []any{"admin", id}}}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.ResolvePrincipal(ctx, "admin"); !errors.Is(err, ErrTooManyMemberships) {
		t.Fatalf("bound=%v", err)
	}
}

func TestPatchPrincipalReplacesMembershipsAndOnlyBumpsOnChange(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	insertActive(t, db, "admin")
	insertActive(t, db, "member")
	if _, err := store.EnsureBootstrapPrincipal(ctx, "admin", nil, nil); err != nil {
		t.Fatal(err)
	}
	seedPrincipalVersion(t, db, "member")
	if _, err := store.CreateRole(ctx, "admin", "viewer", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateRole(ctx, "admin", "auditor", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateGroup(ctx, "admin", "team/a", nil); err != nil {
		t.Fatal(err)
	}

	principal, err := store.PatchPrincipal(ctx, "admin", "member", []string{"viewer"}, []string{"team/a"}, true, true)
	if err != nil || principal.Revision != 2 || !equalNames(principal.Roles, []string{"viewer"}) || !equalNames(principal.Groups, []string{"team/a"}) {
		t.Fatalf("first patch principal=%+v err=%v", principal, err)
	}
	unchanged, err := store.PatchPrincipal(ctx, "admin", "member", []string{"viewer"}, []string{"team/a"}, true, true)
	if err != nil || unchanged.Revision != principal.Revision {
		t.Fatalf("no-op patch principal=%+v err=%v", unchanged, err)
	}
	partial, err := store.PatchPrincipal(ctx, "admin", "member", nil, []string{}, false, true)
	if err != nil || partial.Revision != 3 || !equalNames(partial.Roles, []string{"viewer"}) || len(partial.Groups) != 0 {
		t.Fatalf("partial patch principal=%+v err=%v", partial, err)
	}
	changed, err := store.PatchPrincipal(ctx, "admin", "member", []string{"auditor"}, nil, true, false)
	if err != nil || changed.Revision != 4 || !equalNames(changed.Roles, []string{"auditor"}) || len(changed.Groups) != 0 {
		t.Fatalf("role replacement principal=%+v err=%v", changed, err)
	}
	count(t, db, `SELECT revision FROM rbac_principal_versions WHERE subject=?`, "member", 4)
}

func TestPatchPrincipalFailsClosedForAdminTargetRevisionAndEntities(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	insertActive(t, db, "admin")
	insertActive(t, db, "member")
	insertActive(t, db, "operator")
	if _, err := store.EnsureBootstrapPrincipal(ctx, "admin", nil, nil); err != nil {
		t.Fatal(err)
	}
	seedPrincipalVersion(t, db, "member")
	viewer, err := store.CreateRole(ctx, "admin", "viewer", nil)
	if err != nil {
		t.Fatal(err)
	}
	beforeLastAdmin, err := store.ResolvePrincipal(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PatchPrincipal(ctx, "operator", "member", []string{"viewer"}, nil, true, false); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("non-admin patch=%v", err)
	}
	if _, err := store.PatchPrincipal(ctx, "admin", "missing", []string{"viewer"}, nil, true, false); !errors.Is(err, ErrInactiveSubject) {
		t.Fatalf("inactive target patch=%v", err)
	}
	if _, err := store.PatchPrincipal(ctx, "admin", "member", []string{"missing"}, nil, true, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing role patch=%v", err)
	}
	if _, err := store.PatchPrincipal(ctx, "admin", "admin", []string{}, nil, true, false); !errors.Is(err, ErrConflict) {
		t.Fatalf("last admin removal=%v", err)
	}
	admin, err := store.ResolvePrincipal(ctx, "admin")
	if err != nil || !equalNames(admin.Roles, []string{AdminRole}) || admin.Revision != beforeLastAdmin.Revision {
		t.Fatalf("last admin changed principal=%+v err=%v", admin, err)
	}
	changed, err := store.PatchPrincipal(ctx, "admin", "member", []string{"viewer"}, nil, true, false)
	if err != nil || changed.Revision != 2 {
		t.Fatalf("seed membership=%+v err=%v", changed, err)
	}
	if _, err := store.replaceMemberships(ctx, "admin", nil, "member", 1, []string{}, nil, true, false); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale revision mutation=%v", err)
	}
	current, err := store.ResolvePrincipal(ctx, "member")
	if err != nil || current.Revision != 2 || !equalNames(current.Roles, []string{viewer.Name}) {
		t.Fatalf("stale CAS changed principal=%+v err=%v", current, err)
	}
}

func TestPatchPrincipalSelfDemotionAndRevocationInterpositionAreAtomic(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	insertActive(t, db, "admin")
	insertActive(t, db, "backup")
	insertActive(t, db, "member")
	if _, err := store.EnsureBootstrapPrincipal(ctx, "admin", nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnsureBootstrapPrincipal(ctx, "backup", nil, nil); err != nil {
		t.Fatal(err)
	}
	seedPrincipalVersion(t, db, "member")
	if _, err := store.CreateRole(ctx, "admin", "viewer", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateGroup(ctx, "admin", "team/a", nil); err != nil {
		t.Fatal(err)
	}
	seed, err := store.PatchPrincipal(ctx, "admin", "admin", []string{AdminRole, "viewer"}, []string{"team/a"}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	demoted, err := store.PatchPrincipal(ctx, "admin", "admin", []string{"viewer"}, []string{"team/a"}, true, true)
	if err != nil || demoted.Revision != seed.Revision+1 || !equalNames(demoted.Roles, []string{"viewer"}) || !equalNames(demoted.Groups, []string{"team/a"}) {
		t.Fatalf("self demotion principal=%+v err=%v", demoted, err)
	}
	if _, err := store.PatchPrincipal(ctx, "backup", "backup", []string{}, nil, true, false); !errors.Is(err, ErrConflict) {
		t.Fatalf("second admin demotion=%v", err)
	}

	if _, err := store.PatchPrincipal(ctx, "backup", "member", []string{"viewer"}, []string{"team/a"}, true, true); err != nil {
		t.Fatal(err)
	}
	before, err := store.ResolvePrincipal(ctx, "member")
	if err != nil {
		t.Fatal(err)
	}
	store.beforeMembershipExecute = func() {
		if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "rbac-revoke-before-membership", SQL: `UPDATE identity_users SET disabled=1 WHERE subject='backup'`}); err != nil {
			t.Errorf("revoke actor: %v", err)
		}
	}
	defer func() { store.beforeMembershipExecute = nil }()
	if _, err := store.PatchPrincipal(ctx, "backup", "member", []string{}, []string{}, true, true); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked interposition=%v", err)
	}
	after, err := store.ResolvePrincipal(ctx, "member")
	if err != nil || after.Revision != before.Revision || !equalNames(after.Roles, entityNames(before.Roles)) || !equalNames(after.Groups, entityNames(before.Groups)) {
		t.Fatalf("revoked interposition changed principal before=%+v after=%+v err=%v", before, after, err)
	}
}

func TestPatchPrincipalFailedGuardUsesNewAttemptIDOnRetry(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	insertActive(t, db, "admin")
	insertActive(t, db, "member")
	if _, err := store.EnsureBootstrapPrincipal(ctx, "admin", nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateRole(ctx, "admin", "viewer", nil); err != nil {
		t.Fatal(err)
	}
	store.beforeMembershipExecute = func() {
		if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "rbac-disable-before-attempt", SQL: `UPDATE identity_users SET disabled=1 WHERE subject='admin'`}); err != nil {
			t.Errorf("disable actor: %v", err)
		}
	}
	if _, err := store.PatchPrincipal(ctx, "admin", "member", []string{"viewer"}, nil, true, false); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("guarded attempt=%v", err)
	}
	store.beforeMembershipExecute = nil
	count(t, db, `SELECT COUNT(*) FROM rbac_principal_versions WHERE subject=?`, "member", 0)
	count(t, db, `SELECT COUNT(*) FROM rbac_user_roles WHERE subject=?`, "member", 0)
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "rbac-enable-before-retry", SQL: `UPDATE identity_users SET disabled=0 WHERE subject='admin'`}); err != nil {
		t.Fatal(err)
	}
	principal, err := store.PatchPrincipal(ctx, "admin", "member", []string{"viewer"}, nil, true, false)
	if err != nil || principal.Revision != 2 || !equalNames(principal.Roles, []string{"viewer"}) {
		t.Fatalf("retry principal=%+v err=%v", principal, err)
	}
}

// A caller that loses membership admission must not apply anything. Both
// callers below read the same snapshot, and the frozen clock makes them predict
// the same next revision/marker, which is exactly the case a state marker alone
// cannot tell apart.
func TestPatchPrincipalLostAdmissionRollsBackCompletely(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	store.now = func() time.Time { return time.UnixMilli(1_700_000_000_000).UTC() }
	for _, subject := range []string{"admin", "backup", "member"} {
		insertActive(t, db, subject)
	}
	for _, admin := range []string{"admin", "backup"} {
		if _, err := store.EnsureBootstrapPrincipal(ctx, admin, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	seedPrincipalVersion(t, db, "member")
	for _, name := range []string{"viewer", "editor", "auditor"} {
		if _, err := store.CreateRole(ctx, "admin", name, nil); err != nil {
			t.Fatal(err)
		}
	}
	if seeded, err := store.PatchPrincipal(ctx, "admin", "member", []string{"viewer"}, nil, true, false); err != nil || seeded.Revision != 2 {
		t.Fatalf("seed principal=%+v err=%v", seeded, err)
	}

	// A synchronized caller wins admission before this snapshot commits.
	store.beforeMembershipExecute = func() {
		store.beforeMembershipExecute = nil
		if _, err := store.PatchPrincipal(ctx, "backup", "member", []string{"editor"}, nil, true, false); err != nil {
			t.Errorf("winning membership: %v", err)
		}
	}
	loser, err := store.PatchPrincipal(ctx, "admin", "member", []string{"auditor"}, nil, true, false)
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("lost admission principal=%+v err=%v", loser, err)
	}
	current, err := store.ResolvePrincipal(ctx, "member")
	if err != nil || current.Revision != 3 || !equalNames(current.Roles, []string{"editor"}) {
		t.Fatalf("lost admission changed principal=%+v err=%v", current, err)
	}

	// The same caller, now revoked between snapshot and commit, still wins
	// nothing even though its previous revision/marker prediction matched.
	store.beforeMembershipExecute = func() {
		store.beforeMembershipExecute = nil
		if _, err := store.PatchPrincipal(ctx, "backup", "member", []string{"viewer"}, nil, true, false); err != nil {
			t.Errorf("winning membership: %v", err)
		}
		if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "rbac-revoke-admin-midflight", SQL: `UPDATE identity_users SET disabled=1 WHERE subject='admin'`}); err != nil {
			t.Errorf("revoke actor: %v", err)
		}
	}
	defer func() { store.beforeMembershipExecute = nil }()
	loser, err = store.PatchPrincipal(ctx, "admin", "member", []string{"auditor"}, nil, true, false)
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked lost admission principal=%+v err=%v", loser, err)
	}
	current, err = store.ResolvePrincipal(ctx, "member")
	if err != nil || current.Revision != 4 || !equalNames(current.Roles, []string{"viewer"}) {
		t.Fatalf("revoked lost admission changed principal=%+v err=%v", current, err)
	}
}

// The final-administrator guard must use the same current-time eligibility as
// authentication, so housekeeping timing cannot change its answer.
func TestLastUsableAdminGuardExcludesExpiredAccounts(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	now := time.UnixMilli(1_700_000_000_000).UTC()
	store.now = func() time.Time { return now }
	insertActive(t, db, "admin")
	insertActive(t, db, "backup")
	for _, admin := range []string{"admin", "backup"} {
		if _, err := store.EnsureBootstrapPrincipal(ctx, admin, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "rbac-expire-backup", SQL: `UPDATE identity_users SET user_expires_at_unix_ms=? WHERE subject='backup'`, Args: []any{now.UnixMilli()}}); err != nil {
		t.Fatal(err)
	}

	assertSelfDemotionRefused := func(state string) {
		t.Helper()
		if _, err := store.PatchPrincipal(ctx, "admin", "admin", []string{}, nil, true, false); !errors.Is(err, ErrConflict) {
			t.Fatalf("last usable admin self demotion (%s)=%v", state, err)
		}
		remaining, err := store.ResolvePrincipal(ctx, "admin")
		if err != nil || !equalNames(remaining.Roles, []string{AdminRole}) {
			t.Fatalf("last usable admin changed principal (%s)=%+v err=%v", state, remaining, err)
		}
	}
	assertSelfDemotionRefused("expired but unswept")
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "rbac-sweep-backup", SQL: `UPDATE identity_users SET disabled=1 WHERE subject='backup'`}); err != nil {
		t.Fatal(err)
	}
	assertSelfDemotionRefused("after housekeeping disabled it")

	// Removing an unusable administrator's own role loses no administrative
	// access, so the guard must not report it as the last administrator.
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "rbac-reenable-backup", SQL: `UPDATE identity_users SET disabled=0 WHERE subject='backup'`}); err != nil {
		t.Fatal(err)
	}
	if demoted, err := store.PatchPrincipal(ctx, "admin", "backup", []string{}, nil, true, false); err != nil || containsName(entityNames(demoted.Roles), AdminRole) {
		t.Fatalf("expired admin demotion=%+v err=%v", demoted, err)
	}
}

func TestDelegatedPatchPreservesUnmanagedGroupsAndEscalationGuards(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	insertActive(t, db, "admin")
	insertActive(t, db, "delegated")
	insertActive(t, db, "member")
	if _, err := store.EnsureBootstrapPrincipal(ctx, "admin", nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"team/a", "team/b", "other/x"} {
		if _, err := store.CreateGroup(ctx, "admin", name, nil); err != nil {
			t.Fatal(err)
		}
	}
	delegatedRole, err := store.CreateRole(ctx, "admin", "goauthy_admin:team/*", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "rbac-delegated-seed", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO rbac_principal_versions (subject,revision,updated_at_unix_ms) VALUES (?,1,0)`, Args: []any{"delegated"}},
		{SQL: `INSERT INTO rbac_user_roles (subject,role_id,granted_at_unix_ms) VALUES (?, ?, 0)`, Args: []any{"delegated", delegatedRole.ID}},
		{SQL: `INSERT INTO rbac_principal_versions (subject,revision,updated_at_unix_ms) VALUES (?,1,0)`, Args: []any{"member"}},
		{SQL: `INSERT INTO rbac_user_groups (subject,group_id,granted_at_unix_ms) SELECT ?,id,0 FROM rbac_groups WHERE name IN ('team/a','other/x')`, Args: []any{"member"}},
	}}); err != nil {
		t.Fatal(err)
	}
	changed, err := store.PatchPrincipal(ctx, "delegated", "member", nil, []string{"team/b", "other/x"}, false, true)
	if err != nil || !equalNames(changed.Groups, []string{"other/x", "team/b"}) {
		t.Fatalf("delegated patch=%+v err=%v", changed, err)
	}
	before, err := store.ResolvePrincipal(ctx, "member")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PatchPrincipal(ctx, "delegated", "member", nil, []string{"other/x", "other/new"}, false, true); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("unmanaged addition=%v", err)
	}
	after, err := store.ResolvePrincipal(ctx, "member")
	if err != nil || after.Revision != before.Revision || !equalNames(after.Groups, entityNames(before.Groups)) {
		t.Fatalf("unmanaged addition changed state before=%+v after=%+v err=%v", before, after, err)
	}
	if _, err := store.PatchPrincipal(ctx, "delegated", "member", []string{"viewer"}, nil, true, false); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("role replacement=%v", err)
	}
	if _, err := store.PatchPrincipal(ctx, "delegated", "delegated", nil, []string{}, false, true); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("self target=%v", err)
	}
}

func TestDelegatedPatchRevocationInterpositionIsAtomic(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	insertActive(t, db, "admin")
	insertActive(t, db, "delegated")
	insertActive(t, db, "member")
	if _, err := store.EnsureBootstrapPrincipal(ctx, "admin", nil, nil); err != nil {
		t.Fatal(err)
	}
	group, err := store.CreateGroup(ctx, "admin", "team/a", nil)
	if err != nil {
		t.Fatal(err)
	}
	role, err := store.CreateRole(ctx, "admin", "goauthy_admin:team/a", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "rbac-delegated-revoke-seed", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO rbac_principal_versions (subject,revision,updated_at_unix_ms) VALUES (?,1,0)`, Args: []any{"delegated"}},
		{SQL: `INSERT INTO rbac_user_roles (subject,role_id,granted_at_unix_ms) VALUES (?, ?, 0)`, Args: []any{"delegated", role.ID}},
		{SQL: `INSERT INTO rbac_principal_versions (subject,revision,updated_at_unix_ms) VALUES (?,1,0)`, Args: []any{"member"}},
	}}); err != nil {
		t.Fatal(err)
	}
	before, err := store.ResolvePrincipal(ctx, "member")
	if err != nil {
		t.Fatal(err)
	}
	store.beforeMembershipExecute = func() {
		if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "rbac-delegated-disable", SQL: `UPDATE identity_users SET disabled=1 WHERE subject='delegated'`}); err != nil {
			t.Errorf("disable actor: %v", err)
		}
	}
	defer func() { store.beforeMembershipExecute = nil }()
	if _, err := store.PatchPrincipal(ctx, "delegated", "member", nil, []string{group.Name}, false, true); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked delegated patch=%v", err)
	}
	after, err := store.ResolvePrincipal(ctx, "member")
	if err != nil || after.Revision != before.Revision || len(after.Groups) != 0 {
		t.Fatalf("revoked delegated patch changed state before=%+v after=%+v err=%v", before, after, err)
	}
}

// TestDeleteGroupSupersedesQueuedSCIMProjection covers a local group removal
// that previously left the remote group and its memberships behind: the queued
// projection is the durable evidence a remote group exists, so the deletion must
// turn every queued projection of that group into a provider-scoped delete in
// the same transaction, including a stale queued membership update.
func TestDeleteGroupSupersedesQueuedSCIMProjection(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	insertActive(t, db, "admin")
	if _, err := store.EnsureBootstrapPrincipal(ctx, "admin", nil, nil); err != nil {
		t.Fatal(err)
	}
	group, err := store.CreateGroup(ctx, "admin", "team/a", nil)
	if err != nil {
		t.Fatal(err)
	}
	externalID := "group:" + group.ID
	projection := time.UnixMilli(1_700_000_000_000).UTC()
	var delivered []scim.Request
	queue := scim.NewOutbox(db, func(context.Context, string) (scim.Reconciler, error) {
		return rbacSCIMReconciler(func(_ context.Context, request scim.Request) (scim.Result, error) {
			delivered = append(delivered, request)
			return scim.Result{Action: scim.ActionCreated, RemoteID: "remote-group"}, nil
		}), nil
	}, scim.OutboxConfig{Random: bytes.NewReader(bytes.Repeat([]byte{7}, 512))})
	if _, err := queue.EnqueueGroup(ctx, "provider", scim.Group{ExternalID: externalID, DisplayName: "team/a", Members: []scim.GroupMember{{Value: "remote-a", Display: "alice"}}}, projection); err != nil {
		t.Fatal(err)
	}
	if err := queue.Step(ctx, projection); err != nil {
		t.Fatal(err)
	}
	// The projection row must outlive outbox retention while its group exists:
	// it is the durable evidence the deletion below turns into a remote delete.
	if _, err := queue.Cleanup(ctx, projection.Add(48*time.Hour), 128); err != nil {
		t.Fatal(err)
	}
	synced, found, err := queue.LookupGroup(ctx, "provider", externalID)
	if err != nil || !found || synced.Status != "succeeded" || synced.Request.Delete {
		t.Fatalf("synced projection=%+v found=%v err=%v", synced, found, err)
	}
	// A stale queued membership update must not survive the local deletion, and
	// every provider that holds a projection of the group must be superseded.
	clients := []string{"provider", "provider-2"}
	staleRevisions := make(map[string]int64, len(clients))
	for _, clientID := range clients {
		previous := int64(0)
		if clientID == "provider" {
			previous = synced.Revision
		}
		if _, err := queue.EnqueueGroup(ctx, clientID, scim.Group{ExternalID: externalID, DisplayName: "team/a"}, projection); err != nil {
			t.Fatal(err)
		}
		stale, found, err := queue.LookupGroup(ctx, clientID, externalID)
		if err != nil || !found || stale.Request.Delete || stale.Revision <= previous {
			t.Fatalf("stale projection for %s=%+v found=%v err=%v", clientID, stale, found, err)
		}
		staleRevisions[clientID] = stale.Revision
	}
	if err := store.DeleteGroup(ctx, "admin", group.ID, group.Revision); err != nil {
		t.Fatal(err)
	}
	for _, clientID := range clients {
		job, found, err := queue.LookupGroup(ctx, clientID, externalID)
		if err != nil || !found || job.Status != "pending" || !job.Request.Delete || job.Request.DeletePolicy != scim.DeleteRemote || job.Request.Group.ExternalID != externalID || job.Revision != staleRevisions[clientID]+1 {
			t.Fatalf("superseded projection for %s=%+v found=%v err=%v", clientID, job, found, err)
		}
	}
	// A restarted worker delivers the recorded deletion and nothing stale.
	delivered = nil
	worker := scim.NewOutbox(db, func(context.Context, string) (scim.Reconciler, error) {
		return rbacSCIMReconciler(func(_ context.Context, request scim.Request) (scim.Result, error) {
			delivered = append(delivered, request)
			return scim.Result{Action: scim.ActionDeleted, RemoteID: "remote-group"}, nil
		}), nil
	}, scim.OutboxConfig{Random: bytes.NewReader(bytes.Repeat([]byte{8}, 256))})
	for range clients {
		if err := worker.Step(ctx, projection.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if len(delivered) != len(clients) {
		t.Fatalf("delivered=%+v", delivered)
	}
	for _, request := range delivered {
		if !request.Delete || request.Group.ExternalID != externalID || request.DeletePolicy != scim.DeleteRemote || len(request.Group.Members) != 0 {
			t.Fatalf("delivered=%+v", request)
		}
	}
	// The retained rows are released once the deletions they recorded succeeded.
	if _, err := worker.Cleanup(ctx, projection.Add(48*time.Hour), 128); err != nil {
		t.Fatal(err)
	}
	for _, clientID := range clients {
		if _, found, err := queue.LookupGroup(ctx, clientID, externalID); err != nil || found {
			t.Fatalf("completed deletion retained for %s found=%v err=%v", clientID, found, err)
		}
	}
	// A group that was never projected has no remote representation to remove.
	unprojected, err := store.CreateGroup(ctx, "admin", "team/b", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteGroup(ctx, "admin", unprojected.ID, unprojected.Revision); err != nil {
		t.Fatal(err)
	}
	if _, found, err := queue.LookupGroup(ctx, "provider", "group:"+unprojected.ID); err != nil || found {
		t.Fatalf("unprojected group recorded work found=%v err=%v", found, err)
	}
	// Roles project as SCIM groups too, so their removal supersedes the same
	// kind of queued projection.
	role, err := store.CreateRole(ctx, "admin", "viewer", nil)
	if err != nil {
		t.Fatal(err)
	}
	roleExternalID := "role:" + role.ID
	if _, err := queue.EnqueueGroup(ctx, "provider", scim.Group{ExternalID: roleExternalID, DisplayName: "viewer"}, projection); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteRole(ctx, "admin", role.ID, role.Revision); err != nil {
		t.Fatal(err)
	}
	if job, found, err := queue.LookupGroup(ctx, "provider", roleExternalID); err != nil || !found || job.Status != "pending" || !job.Request.Delete || job.Request.DeletePolicy != scim.DeleteRemote {
		t.Fatalf("role projection=%+v found=%v err=%v", job, found, err)
	}
}

type rbacSCIMReconciler func(context.Context, scim.Request) (scim.Result, error)

func (f rbacSCIMReconciler) Reconcile(ctx context.Context, request scim.Request) (scim.Result, error) {
	return f(ctx, request)
}

// TestDeleteGroupAPIKeySupersedesQueuedSCIMProjection keeps the API-key delete
// path honest: it rewrites the projection statement with the durable mutation
// guard, so the guard's argument must stay in its placeholder position.
func TestDeleteGroupAPIKeySupersedesQueuedSCIMProjection(t *testing.T) {
	t.Parallel()
	ctx, store, db := rbacTestStore(t)
	insertActive(t, db, "admin")
	if _, err := store.EnsureBootstrapPrincipal(ctx, "admin", nil, nil); err != nil {
		t.Fatal(err)
	}
	keys, err := apikey.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	store.BindAPIKeys(keys)
	_, token, err := keys.Create(ctx, nil, apikey.Request{Name: "groups-deleter", Access: []apikey.Access{{Group: "Groups", AccessRights: []apikey.Right{apikey.Delete}}}})
	if err != nil {
		t.Fatal(err)
	}
	key, err := keys.Authenticate(ctx, "API-Key "+token)
	if err != nil {
		t.Fatal(err)
	}
	group, err := store.CreateGroup(ctx, "admin", "team/a", nil)
	if err != nil {
		t.Fatal(err)
	}
	externalID := "group:" + group.ID
	queue := scim.NewOutbox(db, nil, scim.OutboxConfig{Random: bytes.NewReader(bytes.Repeat([]byte{9}, 256))})
	projection := time.UnixMilli(1_700_000_000_000).UTC()
	if _, err := queue.EnqueueGroup(ctx, "provider", scim.Group{ExternalID: externalID, DisplayName: "team/a"}, projection); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteGroupAPIKey(ctx, key, group.ID, group.Revision); err != nil {
		t.Fatal(err)
	}
	job, found, err := queue.LookupGroup(ctx, "provider", externalID)
	if err != nil || !found || job.Status != "pending" || !job.Request.Delete || job.Request.DeletePolicy != scim.DeleteRemote {
		t.Fatalf("api key superseded projection=%+v found=%v err=%v", job, found, err)
	}
	count(t, db, `SELECT COUNT(*) FROM rbac_groups WHERE id=?`, group.ID, 0)
}

var (
	rbacTemplateOnce      sync.Once
	rbacTemplateDirectory string
	rbacTemplateErr       error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if rbacTemplateDirectory != "" {
		_ = os.RemoveAll(rbacTemplateDirectory)
	}
	os.Exit(code)
}

func rbacMigratedTemplate(t *testing.T) string {
	t.Helper()
	rbacTemplateOnce.Do(func() {
		directory, err := os.MkdirTemp("", "goauthy-rbac-template-")
		if err != nil {
			rbacTemplateErr = err
			return
		}
		db, err := rhiza.Open(context.Background(), rhiza.Config{NodeID: "rbac-store-test", DataDir: directory})
		if err != nil {
			rbacTemplateErr = fmt.Errorf("open test template: %w", err)
			return
		}
		if err := storage.Migrate(context.Background(), db); err != nil {
			_ = db.Close()
			rbacTemplateErr = fmt.Errorf("migrate test template: %w", err)
			return
		}
		if err := db.Close(); err != nil {
			rbacTemplateErr = fmt.Errorf("close test template: %w", err)
			return
		}
		rbacTemplateDirectory = directory
	})
	if rbacTemplateErr != nil {
		t.Fatal(rbacTemplateErr)
	}
	return rbacTemplateDirectory
}

func copyDirTree(source, destination string) error {
	return filepath.WalkDir(source, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		target := filepath.Join(destination, relative)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		c2, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, c2, 0o644)
	})
}
func rbacTestStore(t *testing.T) (context.Context, *Store, *rhiza.DB) {
	t.Helper()
	ctx := context.Background()
	directory := t.TempDir()
	if err := copyDirTree(rbacMigratedTemplate(t), directory); err != nil {
		t.Fatal(err)
	}
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "rbac-store-test", DataDir: directory})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store := NewStore(db)
	store.now = func() time.Time { return time.UnixMilli(1_700_000_000_000).UTC() }
	var randomMu sync.Mutex
	var randomByte byte
	store.random = func(dst []byte) (int, error) {
		randomMu.Lock()
		defer randomMu.Unlock()
		for i := range dst {
			randomByte++
			dst[i] = randomByte
		}
		return len(dst), nil
	}
	return ctx, store, db
}
func insertActive(t *testing.T, db storage.Database, subject string) {
	t.Helper()
	if _, err := storage.Execute(context.Background(), db, rhiza.ExecuteRequest{RequestID: "rbac-active-" + subject, SQL: `INSERT INTO identity_users (subject,username,password_phc) VALUES (?, ?, 'phc')`, Args: []any{subject, subject}}); err != nil {
		t.Fatal(err)
	}
}
func seedPrincipalVersion(t *testing.T, db *rhiza.DB, subject string) {
	t.Helper()
	if _, err := storage.Execute(context.Background(), db, rhiza.ExecuteRequest{RequestID: "rbac-version-" + subject, SQL: `INSERT INTO rbac_principal_versions (subject,revision,updated_at_unix_ms) VALUES (?,1,0)`, Args: []any{subject}}); err != nil {
		t.Fatal(err)
	}
}
func count(t *testing.T, db storage.Database, sql string, arg any, want int64) {
	t.Helper()
	result, err := db.Query(context.Background(), rhiza.QueryRequest{SQL: sql, Args: []any{arg}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 1 || len(result.Rows[0]) != 1 || result.Rows[0][0] != want {
		t.Fatalf("count rows=%#v err=%v want=%d", result.Rows, err, want)
	}
}
func roleByName(t *testing.T, db storage.Database, name string) string {
	t.Helper()
	result, err := db.Query(context.Background(), rhiza.QueryRequest{SQL: `SELECT id FROM rbac_roles WHERE name=?`, Args: []any{name}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 1 {
		t.Fatalf("role=%#v err=%v", result.Rows, err)
	}
	id, ok := result.Rows[0][0].(string)
	if !ok {
		t.Fatal("role id type")
	}
	return id
}
func fmtName(i int) string { return fmt.Sprintf("r%02d", i) }
