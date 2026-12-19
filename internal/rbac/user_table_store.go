package rbac

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

var userTableIDPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`)

// UserTablePrincipal is the table-local membership snapshot.
type UserTablePrincipal struct {
	Roles    []Entity `json:"roles"`
	Groups   []Entity `json:"groups"`
	Revision int64    `json:"revision"`
}

func validUserTable(tableID, userID string) bool {
	return userTableIDPattern.MatchString(tableID) && tableID != "_admin" && validID(userID)
}

func tableGuard(guard func() (string, []any)) (string, []any) {
	if guard == nil {
		return "0=1", nil
	}
	g, args := guard()
	if g == "" {
		return "0=1", nil
	}
	return g, args
}

func (s *Store) CreateUserTableRole(ctx context.Context, tableID, name string, meta json.RawMessage, guard func() (string, []any)) (Entity, error) {
	return s.createUserTableEntity(ctx, tableID, name, meta, false, guard)
}
func (s *Store) CreateUserTableGroup(ctx context.Context, tableID, name string, meta json.RawMessage, guard func() (string, []any)) (Entity, error) {
	return s.createUserTableEntity(ctx, tableID, name, meta, true, guard)
}
func (s *Store) createUserTableEntity(ctx context.Context, tableID, name string, meta json.RawMessage, group bool, guard func() (string, []any)) (Entity, error) {
	if s == nil || s.db == nil || !validUserTable(tableID, "user") || validateName(name, group) != nil {
		return Entity{}, ErrInvalid
	}
	if err := s.requireUserTableAccess(ctx, tableID, guard); err != nil {
		return Entity{}, err
	}
	value, err := canonicalMeta(meta)
	if err != nil {
		return Entity{}, err
	}
	id, err := s.randomID()
	if err != nil {
		return Entity{}, err
	}
	table := "user_table_rbac_roles"
	if group {
		table = "user_table_rbac_groups"
	}
	g, args := tableGuard(guard)
	now := s.now().UTC().Truncate(1e6).UnixMilli()
	stmt := rhiza.SQLStatement{SQL: fmt.Sprintf(`INSERT INTO %s(id,table_id,name,meta_json,revision,created_at_unix_ms,updated_at_unix_ms) SELECT ?,?,?,?,1,?,? WHERE EXISTS(SELECT 1 FROM login_collection_definitions WHERE id=?) AND (%s)`, table, g), Args: append([]any{id, tableID, name, value, now, now, tableID}, args...)}
	err = s.executeUserTable(ctx, "create", tableID, id, []rhiza.SQLStatement{stmt})
	entity, found, loadErr := s.userTableEntity(ctx, table, tableID, id)
	if loadErr != nil {
		return Entity{}, loadErr
	}
	if found && entity.Name == name && equalMeta(entity.Meta, value) {
		return entity, nil
	}
	if existing, exists, e := s.userTableEntityByName(ctx, table, tableID, name); e != nil {
		return Entity{}, e
	} else if exists {
		_ = existing
		return Entity{}, ErrConflict
	}
	if err != nil {
		return Entity{}, err
	}
	return Entity{}, ErrUnauthorized
}

func (s *Store) ListUserTableRoles(ctx context.Context, tableID string, guard func() (string, []any)) ([]Entity, error) {
	return s.listUserTableEntities(ctx, tableID, "user_table_rbac_roles", guard)
}
func (s *Store) ListUserTableGroups(ctx context.Context, tableID string, guard func() (string, []any)) ([]Entity, error) {
	return s.listUserTableEntities(ctx, tableID, "user_table_rbac_groups", guard)
}
func (s *Store) listUserTableEntities(ctx context.Context, tableID, table string, guard func() (string, []any)) ([]Entity, error) {
	if s == nil || s.db == nil || !userTableIDPattern.MatchString(tableID) {
		return nil, ErrInvalid
	}
	if err := s.requireUserTableAccess(ctx, tableID, guard); err != nil {
		return nil, err
	}
	g, args := tableGuard(guard)
	r, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: fmt.Sprintf(`WITH allowed AS (SELECT 1 WHERE EXISTS(SELECT 1 FROM login_collection_definitions WHERE id=?) AND (%s)) SELECT id,name,meta_json,revision FROM %s WHERE table_id=? AND EXISTS(SELECT 1 FROM allowed) ORDER BY name,id`, g, table), Args: append([]any{tableID}, append(args, tableID)...), Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return nil, err
	}
	out := make([]Entity, 0, len(r.Rows))
	for _, row := range r.Rows {
		e, x := rowEntity(row)
		if x != nil {
			return nil, x
		}
		out = append(out, e)
	}
	return out, nil
}

func (s *Store) GetUserTableRole(ctx context.Context, tableID, id string, guard func() (string, []any)) (Entity, error) {
	return s.getUserTableEntity(ctx, tableID, id, "user_table_rbac_roles", guard)
}
func (s *Store) GetUserTableGroup(ctx context.Context, tableID, id string, guard func() (string, []any)) (Entity, error) {
	return s.getUserTableEntity(ctx, tableID, id, "user_table_rbac_groups", guard)
}
func (s *Store) getUserTableEntity(ctx context.Context, tableID, id, table string, guard func() (string, []any)) (Entity, error) {
	if _, err := s.ListUserTableRoles(ctx, tableID, guard); err != nil {
		return Entity{}, err
	}
	e, ok, err := s.userTableEntity(ctx, table, tableID, id)
	if err != nil {
		return Entity{}, err
	}
	if !ok {
		return Entity{}, ErrNotFound
	}
	return e, nil
}

func (s *Store) UpdateUserTableRole(ctx context.Context, tableID, id string, rev int64, name string, meta json.RawMessage, guard func() (string, []any)) (Entity, error) {
	return s.updateUserTableEntity(ctx, tableID, id, rev, name, meta, false, guard)
}
func (s *Store) UpdateUserTableGroup(ctx context.Context, tableID, id string, rev int64, name string, meta json.RawMessage, guard func() (string, []any)) (Entity, error) {
	return s.updateUserTableEntity(ctx, tableID, id, rev, name, meta, true, guard)
}
func (s *Store) updateUserTableEntity(ctx context.Context, tableID, id string, rev int64, name string, meta json.RawMessage, group bool, guard func() (string, []any)) (Entity, error) {
	if s == nil || s.db == nil || !validUserTable(tableID, "user") || !validID(id) || rev < 1 || validateName(name, group) != nil {
		return Entity{}, ErrInvalid
	}
	if err := s.requireUserTableAccess(ctx, tableID, guard); err != nil {
		return Entity{}, err
	}
	v, err := canonicalMeta(meta)
	if err != nil {
		return Entity{}, err
	}
	table, members, col := "user_table_rbac_roles", "user_table_rbac_user_roles", "role_id"
	if group {
		table, members, col = "user_table_rbac_groups", "user_table_rbac_user_groups", "group_id"
	}
	g, args := tableGuard(guard)
	now := s.now().UTC().Truncate(1e6).UnixMilli()
	exists := fmt.Sprintf(`EXISTS(SELECT 1 FROM %s WHERE id=? AND table_id=? AND revision=?) AND EXISTS(SELECT 1 FROM login_collection_definitions WHERE id=?) AND (%s)`, table, g)
	one := int64(1)
	stmts := []rhiza.SQLStatement{{SQL: fmt.Sprintf(`UPDATE user_table_rbac_principal_versions SET revision=revision+1,updated_at_unix_ms=? WHERE table_id=? AND user_id IN(SELECT user_id FROM %s WHERE table_id=? AND %s=?) AND %s`, members, col, exists), Args: append([]any{now, tableID, tableID, id, id, tableID, rev, tableID}, args...)}, {SQL: fmt.Sprintf(`UPDATE %s SET name=?,meta_json=?,revision=revision+1,updated_at_unix_ms=? WHERE id=? AND table_id=? AND revision=? AND EXISTS(SELECT 1 FROM login_collection_definitions WHERE id=?) AND (%s)`, table, g), Args: append([]any{name, v, now, id, tableID, rev, tableID}, args...), ExpectedRowsAffected: &one}}
	err = s.executeUserTable(ctx, "update", tableID, id, stmts)
	e, ok, load := s.userTableEntity(ctx, table, tableID, id)
	if load != nil {
		return Entity{}, load
	}
	if ok && e.Revision == rev+1 && e.Name == name && equalMeta(e.Meta, v) {
		return e, nil
	}
	if other, yes, x := s.userTableEntityByName(ctx, table, tableID, name); x != nil {
		return Entity{}, x
	} else if yes && other.ID != id {
		return Entity{}, ErrConflict
	}
	if !ok {
		return Entity{}, ErrNotFound
	}
	if err != nil {
		if accessErr := s.requireUserTableAccess(ctx, tableID, guard); accessErr != nil {
			return Entity{}, accessErr
		}
		return Entity{}, err
	}
	return Entity{}, ErrConflict
}

func (s *Store) DeleteUserTableRole(ctx context.Context, tableID, id string, rev int64, guard func() (string, []any)) error {
	return s.deleteUserTableEntity(ctx, tableID, id, rev, false, guard)
}
func (s *Store) DeleteUserTableGroup(ctx context.Context, tableID, id string, rev int64, guard func() (string, []any)) error {
	return s.deleteUserTableEntity(ctx, tableID, id, rev, true, guard)
}
func (s *Store) deleteUserTableEntity(ctx context.Context, tableID, id string, rev int64, group bool, guard func() (string, []any)) error {
	if s == nil || s.db == nil || !validUserTable(tableID, "user") || !validID(id) || rev < 1 {
		return ErrInvalid
	}
	if err := s.requireUserTableAccess(ctx, tableID, guard); err != nil {
		return err
	}
	table, members, col := "user_table_rbac_roles", "user_table_rbac_user_roles", "role_id"
	if group {
		table, members, col = "user_table_rbac_groups", "user_table_rbac_user_groups", "group_id"
	}
	g, args := tableGuard(guard)
	now := s.now().UTC().Truncate(1e6).UnixMilli()
	exists := fmt.Sprintf(`EXISTS(SELECT 1 FROM %s WHERE id=? AND table_id=? AND revision=?) AND EXISTS(SELECT 1 FROM login_collection_definitions WHERE id=?) AND (%s)`, table, g)
	one := int64(1)
	stmts := []rhiza.SQLStatement{{SQL: fmt.Sprintf(`UPDATE user_table_rbac_principal_versions SET revision=revision+1,updated_at_unix_ms=? WHERE table_id=? AND user_id IN(SELECT user_id FROM %s WHERE table_id=? AND %s=?) AND %s`, members, col, exists), Args: append([]any{now, tableID, tableID, id, id, tableID, rev, tableID}, args...)}, {SQL: fmt.Sprintf(`DELETE FROM %s WHERE table_id=? AND %s=? AND %s`, members, col, exists), Args: append([]any{tableID, id, id, tableID, rev, tableID}, args...)}, {SQL: fmt.Sprintf(`DELETE FROM %s WHERE id=? AND table_id=? AND revision=? AND EXISTS(SELECT 1 FROM login_collection_definitions WHERE id=?) AND (%s)`, table, g), Args: append([]any{id, tableID, rev, tableID}, args...), ExpectedRowsAffected: &one}}
	err := s.executeUserTable(ctx, "delete", tableID, id, stmts)
	_, ok, load := s.userTableEntity(ctx, table, tableID, id)
	if load != nil {
		return load
	}
	if !ok {
		return nil
	}
	if err != nil {
		if accessErr := s.requireUserTableAccess(ctx, tableID, guard); accessErr != nil {
			return accessErr
		}
		return err
	}
	return ErrConflict
}

func (s *Store) PatchUserTablePrincipal(ctx context.Context, tableID, userID string, roles, groups []string, replaceRoles, replaceGroups bool, guard func() (string, []any)) (UserTablePrincipal, error) {
	if !validUserTable(tableID, userID) || (!replaceRoles && !replaceGroups) {
		return UserTablePrincipal{}, ErrInvalid
	}
	if err := s.requireUserTableAccess(ctx, tableID, guard); err != nil {
		return UserTablePrincipal{}, err
	}
	var err error
	if replaceRoles {
		roles, err = canonicalNames(roles, false)
		if err != nil {
			return UserTablePrincipal{}, err
		}
	}
	if replaceGroups {
		groups, err = canonicalNames(groups, true)
		if err != nil {
			return UserTablePrincipal{}, err
		}
	}
	before, err := s.userTablePrincipal(ctx, tableID, userID, false)
	if err != nil {
		return UserTablePrincipal{}, err
	}
	if !replaceRoles {
		roles = entityNames(before.Roles)
	}
	if !replaceGroups {
		groups = entityNames(before.Groups)
	}
	if equalNames(before.Roles, roles) && equalNames(before.Groups, groups) {
		return before, nil
	}
	g, args := tableGuard(guard)
	now := s.now().UTC().Truncate(1e6).UnixMilli()
	auth := `EXISTS(SELECT 1 FROM login_collection_users WHERE collection_id=? AND id=?) AND EXISTS(SELECT 1 FROM login_collection_definitions WHERE id=?) AND (` + g + `)`
	authArgs := append([]any{tableID, userID, tableID}, args...)
	roleOK, roleArgs := userTableNamesExist("user_table_rbac_roles", tableID, roles)
	groupOK, groupArgs := userTableNamesExist("user_table_rbac_groups", tableID, groups)
	one := int64(1)
	stmts := []rhiza.SQLStatement{{SQL: `INSERT OR IGNORE INTO user_table_rbac_principal_versions(table_id,user_id,revision,updated_at_unix_ms) SELECT ?,?,1,? WHERE ` + auth, Args: append([]any{tableID, userID, now}, authArgs...)}, {SQL: `UPDATE user_table_rbac_principal_versions SET revision=revision+1,updated_at_unix_ms=? WHERE table_id=? AND user_id=? AND revision=? AND ` + auth + ` AND ` + roleOK + ` AND ` + groupOK, Args: append(append(append([]any{now, tableID, userID, before.Revision}, authArgs...), roleArgs...), groupArgs...), ExpectedRowsAffected: &one}}
	if replaceRoles {
		stmts = append(stmts, rhiza.SQLStatement{SQL: `DELETE FROM user_table_rbac_user_roles WHERE table_id=? AND user_id=?`, Args: []any{tableID, userID}})
	}
	// Membership inserts use names in one statement so role IDs remain table-local.
	if replaceRoles {
		stmts = append(stmts, rhiza.SQLStatement{SQL: `INSERT INTO user_table_rbac_user_roles(table_id,user_id,role_id,granted_at_unix_ms) SELECT ?,?,id,? FROM user_table_rbac_roles WHERE table_id=? AND name IN (` + namesPlaceholders(roles) + `)`, Args: append([]any{tableID, userID, now, tableID}, stringsAny(roles)...)})
	}
	if replaceGroups {
		stmts = append(stmts, rhiza.SQLStatement{SQL: `DELETE FROM user_table_rbac_user_groups WHERE table_id=? AND user_id=?`, Args: []any{tableID, userID}}, rhiza.SQLStatement{SQL: `INSERT INTO user_table_rbac_user_groups(table_id,user_id,group_id,granted_at_unix_ms) SELECT ?,?,id,? FROM user_table_rbac_groups WHERE table_id=? AND name IN (` + namesPlaceholders(groups) + `)`, Args: append([]any{tableID, userID, now, tableID}, stringsAny(groups)...)})
	}
	err = s.executeUserTable(ctx, "membership", tableID, userID, stmts)
	after, load := s.userTablePrincipal(ctx, tableID, userID, false)
	if load != nil {
		return UserTablePrincipal{}, load
	}
	if after.Revision == before.Revision+1 && equalNames(after.Roles, roles) && equalNames(after.Groups, groups) {
		return after, nil
	}
	if err != nil {
		return UserTablePrincipal{}, err
	}
	return UserTablePrincipal{}, ErrConflict
}

func (s *Store) requireUserTableAccess(ctx context.Context, tableID string, guard func() (string, []any)) error {
	if s == nil || s.db == nil || !userTableIDPattern.MatchString(tableID) {
		return ErrInvalid
	}
	g, args := tableGuard(guard)
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT EXISTS(SELECT 1 FROM login_collection_definitions WHERE id=?) AND (` + g + `)`, Args: append([]any{tableID}, args...), Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return err
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
		return ErrInvalid
	}
	allowed, ok := result.Rows[0][0].(int64)
	if !ok || allowed != 1 {
		return ErrUnauthorized
	}
	return nil
}

func userTableNamesExist(table, tableID string, names []string) (string, []any) {
	if len(names) == 0 {
		return "1=1", nil
	}
	return fmt.Sprintf(`(SELECT COUNT(*) FROM %s WHERE table_id=? AND name IN (%s))=%d`, table, namesPlaceholders(names), len(names)), append([]any{tableID}, stringsAny(names)...)
}
func (s *Store) ResolveUserTablePrincipal(ctx context.Context, tableID, userID string) (UserTablePrincipal, error) {
	return s.userTablePrincipal(ctx, tableID, userID, true)
}
func (s *Store) userTablePrincipal(ctx context.Context, tableID, userID string, active bool) (UserTablePrincipal, error) {
	if s == nil || s.db == nil || !validUserTable(tableID, userID) {
		return UserTablePrincipal{}, ErrInvalid
	}
	where := `u.collection_id=? AND u.id=?`
	if active {
		where += ` AND u.disabled=0 AND d.enabled=1`
	}
	r, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT COALESCE((SELECT revision FROM user_table_rbac_principal_versions WHERE table_id=? AND user_id=?),1) FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id WHERE ` + where, Args: []any{tableID, userID, tableID, userID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return UserTablePrincipal{}, err
	}
	if len(r.Rows) != 1 {
		return UserTablePrincipal{}, ErrInactiveSubject
	}
	rev, ok := r.Rows[0][0].(int64)
	if !ok || rev < 1 {
		return UserTablePrincipal{}, ErrInvalid
	}
	roles, err := s.userTableMembershipEntities(ctx, "user_table_rbac_roles", "user_table_rbac_user_roles", "role_id", tableID, userID)
	if err != nil {
		return UserTablePrincipal{}, err
	}
	groups, err := s.userTableMembershipEntities(ctx, "user_table_rbac_groups", "user_table_rbac_user_groups", "group_id", tableID, userID)
	return UserTablePrincipal{roles, groups, rev}, err
}
func (s *Store) userTableMembershipEntities(ctx context.Context, entities, members, col, tableID, userID string) ([]Entity, error) {
	r, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: fmt.Sprintf(`SELECT e.id,e.name,e.meta_json,e.revision FROM %s e JOIN %s m ON m.%s=e.id AND m.table_id=e.table_id WHERE m.table_id=? AND m.user_id=? ORDER BY e.name,e.id`, entities, members, col), Args: []any{tableID, userID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return nil, err
	}
	out := make([]Entity, 0, len(r.Rows))
	for _, row := range r.Rows {
		e, x := rowEntity(row)
		if x != nil {
			return nil, x
		}
		out = append(out, e)
	}
	return out, nil
}
func (s *Store) userTableEntity(ctx context.Context, table, tableID, id string) (Entity, bool, error) {
	r, e := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT id,name,meta_json,revision FROM ` + table + ` WHERE table_id=? AND id=?`, Args: []any{tableID, id}, Consistency: rhiza.ConsistencyLinearizable})
	if e != nil {
		return Entity{}, false, e
	}
	if len(r.Rows) == 0 {
		return Entity{}, false, nil
	}
	x, e := rowEntity(r.Rows[0])
	return x, e == nil, e
}
func (s *Store) userTableEntityByName(ctx context.Context, table, tableID, name string) (Entity, bool, error) {
	r, e := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT id,name,meta_json,revision FROM ` + table + ` WHERE table_id=? AND name=?`, Args: []any{tableID, name}, Consistency: rhiza.ConsistencyLinearizable})
	if e != nil {
		return Entity{}, false, e
	}
	if len(r.Rows) == 0 {
		return Entity{}, false, nil
	}
	x, e := rowEntity(r.Rows[0])
	return x, e == nil, e
}
func (s *Store) executeUserTable(ctx context.Context, op, tableID, id string, stmts []rhiza.SQLStatement) error {
	attempt, err := s.randomID()
	if err != nil {
		return err
	}
	_, err = storage.Execute(ctx, s.db, rhiza.ExecuteRequest{RequestID: requestID("user-table-rbac", op, tableID, id, attempt), Statements: stmts})
	return err
}
