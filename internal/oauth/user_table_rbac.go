package oauth

import (
	"context"
	"encoding/json"

	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/rhiza"
)

func (s *Server) currentUserTablePrincipal(ctx context.Context, subject string) (PrincipalClaims, error) {
	tableID, userID, ok := parseUserTableSubject(subject)
	if !ok {
		return PrincipalClaims{}, identity.ErrInactiveSubject
	}
	result, err := s.store.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT
  COALESCE((SELECT revision FROM user_table_rbac_principal_versions WHERE table_id=u.collection_id AND user_id=u.id),1),
  (SELECT json_group_array(r.name) FROM user_table_rbac_user_roles m JOIN user_table_rbac_roles r ON r.table_id=m.table_id AND r.id=m.role_id WHERE m.table_id=u.collection_id AND m.user_id=u.id),
  (SELECT json_group_array(g.name) FROM user_table_rbac_user_groups m JOIN user_table_rbac_groups g ON g.table_id=m.table_id AND g.id=m.group_id WHERE m.table_id=u.collection_id AND m.user_id=u.id)
  FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id
  WHERE u.collection_id=? AND u.id=? AND u.disabled=0 AND d.enabled=1
  AND NOT EXISTS(SELECT 1 FROM identity_users WHERE subject=?)`, Args: []any{tableID, userID, subject}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return PrincipalClaims{}, err
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 3 {
		return PrincipalClaims{}, identity.ErrInactiveSubject
	}
	row := result.Rows[0]
	revision, revisionOK := row[0].(int64)
	roles, rolesOK := row[1].(string)
	groups, groupsOK := row[2].(string)
	if !revisionOK || revision < 1 || !rolesOK || !groupsOK {
		return PrincipalClaims{}, identity.ErrInactiveSubject
	}
	principal := PrincipalClaims{Revision: revision, Roles: []string{}, Groups: []string{}}
	if json.Unmarshal([]byte(roles), &principal.Roles) != nil || json.Unmarshal([]byte(groups), &principal.Groups) != nil {
		return PrincipalClaims{}, identity.ErrInactiveSubject
	}
	return canonicalPrincipalClaims(principal)
}
