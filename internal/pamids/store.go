// Package pamids allocates and reads the stable POSIX identifiers used by
// LDAP and PAM host authentication. User IDs start at 20000, primary groups
// share the user's numeric ID, and named groups start at 40000.
package pamids

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"

	"github.com/mrchypark/rhiza"
)

const pamRole = "goauthy_pam"

type DB interface {
	Query(context.Context, rhiza.QueryRequest) (rhiza.QueryResponse, error)
	Execute(context.Context, rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error)
}

type Store struct{ db DB }

func New(db DB) *Store { return &Store{db: db} }

// Subjects lists active password accounts that hold the goauthy_pam role.
func (s *Store) Subjects(ctx context.Context, limit int) ([]string, error) {
	if s == nil || s.db == nil || limit < 1 {
		return nil, errors.New("invalid PAM directory")
	}
	rows, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT u.subject FROM identity_users u
		JOIN identity_authentication_modes m ON m.subject=u.subject AND m.mode='password'
		JOIN rbac_user_roles ur ON ur.subject=u.subject
		JOIN rbac_roles r ON r.id=ur.role_id
		WHERE u.disabled=0 AND r.name=? ORDER BY u.subject LIMIT ?`, Args: []any{pamRole, limit}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return nil, err
	}
	subjects := make([]string, 0, len(rows.Rows))
	for _, row := range rows.Rows {
		if len(row) == 1 {
			if subject, ok := row[0].(string); ok {
				subjects = append(subjects, subject)
			}
		}
	}
	return subjects, nil
}

// EnsureUserID returns the stable uid and primary gid for a subject.
func (s *Store) EnsureUserID(ctx context.Context, subject string) (int64, int64, error) {
	for attempt := 0; attempt < 4; attempt++ {
		_, err := s.db.Execute(ctx, rhiza.ExecuteRequest{RequestID: requestID(), SQL: `INSERT OR IGNORE INTO pam_directory_ids(subject,uid_number,gid_number)
			SELECT ?, COALESCE((SELECT MAX(uid_number) FROM pam_directory_ids),19999)+1, COALESCE((SELECT MAX(uid_number) FROM pam_directory_ids),19999)+1
			WHERE NOT EXISTS(SELECT 1 FROM pam_directory_ids WHERE subject=?)`, Args: []any{subject, subject}})
		if err != nil {
			continue
		}
		row, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT uid_number,gid_number FROM pam_directory_ids WHERE subject=?`, Args: []any{subject}, Consistency: rhiza.ConsistencyLinearizable})
		if err == nil && len(row.Rows) == 1 && len(row.Rows[0]) == 2 {
			uid, uok := row.Rows[0][0].(int64)
			gid, gok := row.Rows[0][1].(int64)
			if uok && gok {
				return uid, gid, nil
			}
		}
	}
	return 0, 0, errors.New("PAM id allocation failed")
}

// EnsureGroupID returns the stable gid for a named group.
func (s *Store) EnsureGroupID(ctx context.Context, name string) (int64, error) {
	for attempt := 0; attempt < 4; attempt++ {
		_, err := s.db.Execute(ctx, rhiza.ExecuteRequest{RequestID: requestID(), SQL: `INSERT OR IGNORE INTO pam_group_ids(name,gid_number)
			SELECT ?, COALESCE((SELECT MAX(gid_number) FROM pam_group_ids),39999)+1
			WHERE NOT EXISTS(SELECT 1 FROM pam_group_ids WHERE name=?)`, Args: []any{name, name}})
		if err != nil {
			continue
		}
		row, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT gid_number FROM pam_group_ids WHERE name=?`, Args: []any{name}, Consistency: rhiza.ConsistencyLinearizable})
		if err == nil && len(row.Rows) == 1 && len(row.Rows[0]) == 1 {
			if gid, ok := row.Rows[0][0].(int64); ok {
				return gid, nil
			}
		}
	}
	return 0, errors.New("PAM group id allocation failed")
}

func requestID() string {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return "pam-id-fallback"
	}
	return "pam-id-" + hex.EncodeToString(raw)
}
