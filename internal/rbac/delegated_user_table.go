package rbac

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
)

// UserTableAdminRolePrefix scopes delegated _admin roles to one service user table.
// Delegated admins remain _admin accounts in identity_users; service-table roles
// never grant access to GoAuthy management APIs.
const UserTableAdminRolePrefix = AdminRole + ":user_table:"

// UserTableAdminRole returns the canonical delegated-admin role name for tableID.
func UserTableAdminRole(tableID string) string {
	return UserTableAdminRolePrefix + tableID
}

// userTableAdminGuard evaluates global goauthy_admin OR table-scoped
// goauthy_admin:user_table:<tableID> inside the caller's linearizable transaction.
func userTableAdminGuard(actor, tableID string) (string, []any) {
	return `EXISTS (
		SELECT 1 FROM identity_users u
		JOIN rbac_user_roles m ON m.subject=u.subject
		JOIN rbac_roles r ON r.id=m.role_id
		WHERE u.subject=? AND u.disabled=0
		AND (r.name=? OR r.name=?)
	)`, []any{actor, AdminRole, UserTableAdminRole(tableID)}
}

// anyUserTableAdminGuard allows global admins and any active _admin holding at
// least one goauthy_admin:user_table:<id> role (used for filtered listing only).
func anyUserTableAdminGuard(actor string) (string, []any) {
	return `EXISTS (
		SELECT 1 FROM identity_users u
		JOIN rbac_user_roles m ON m.subject=u.subject
		JOIN rbac_roles r ON r.id=m.role_id
		WHERE u.subject=? AND u.disabled=0
		AND (r.name=? OR (substr(r.name,1,?)=? AND length(r.name)>?))
	)`, []any{actor, AdminRole, len(UserTableAdminRolePrefix), UserTableAdminRolePrefix, len(UserTableAdminRolePrefix)}
}

type userTableAccess struct {
	actor     string
	isGlobal  bool
	allowed   map[string]bool
	authority string
	guard     func() (string, []any)
}

func (a userTableAccess) logMutation(tableID, method, path, outcome string) {
	slog.Info("user_table admin action", "actor", a.actor, "collection_id", tableID, "authority", a.authority, "method", method, "path", path, "outcome", outcome)
}

// managedUserTables returns (isGlobal, allowedTableIDs) for an _admin subject.
func (s *Store) managedUserTables(ctx context.Context, actor string) (bool, map[string]bool, error) {
	principal, err := s.ResolvePrincipal(ctx, actor)
	if err != nil {
		return false, nil, err
	}
	allowed := map[string]bool{}
	for _, role := range entityNames(principal.Roles) {
		if role == AdminRole {
			return true, nil, nil
		}
		if strings.HasPrefix(role, UserTableAdminRolePrefix) {
			if id := strings.TrimPrefix(role, UserTableAdminRolePrefix); id != "" {
				allowed[id] = true
			}
		}
	}
	return false, allowed, nil
}

// userTableActor reuses actorFor(allowDelegated=true) to enforce session binding,
// adminForceMFA, CSRF, and active _admin status, then restricts delegated admins
// to their exact goauthy_admin:user_table:<tableID> scope (or any assigned table
// when tableID == "" for filtered GET /auth/v1/user-tables listing).
func (h *Handler) userTableActor(w http.ResponseWriter, r *http.Request, tableID string, mutation bool) (userTableAccess, bool) {
	actor, ok := h.actorFor(w, r, mutation, true)
	if !ok {
		return userTableAccess{}, false
	}
	isGlobal, allowed, err := h.store.managedUserTables(r.Context(), actor)
	if err != nil {
		h.unavailable(w)
		return userTableAccess{}, false
	}
	if tableID == "" {
		if !isGlobal && len(allowed) == 0 {
			h.genericUnauthorized(w)
			return userTableAccess{}, false
		}
		return userTableAccess{
			actor:    actor,
			isGlobal: isGlobal,
			allowed:  allowed,
			guard:    func() (string, []any) { return anyUserTableAdminGuard(actor) },
		}, true
	}
	if !isGlobal && !allowed[tableID] {
		h.genericUnauthorized(w)
		return userTableAccess{}, false
	}
	authority := "global"
	if !isGlobal {
		authority = "delegated:" + tableID
	}
	return userTableAccess{
		actor:     actor,
		isGlobal:  isGlobal,
		allowed:   allowed,
		authority: authority,
		guard:     func() (string, []any) { return userTableAdminGuard(actor, tableID) },
	}, true
}
