// Package pamhttp exposes the server side of host authentication for a PAM
// module. A deployment token authenticates the host agent; the account still
// needs the goauthy_pam role and a local password.
package pamhttp

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/rbac"
	"github.com/mrchypark/rhiza"
)

const pamRole = "goauthy_pam"

type IdentityStore interface {
	Authenticate(context.Context, string, []byte) (identity.Authentication, error)
	AccountProfileBySubject(context.Context, string) (identity.AccountProfile, error)
}

type RBACStore interface {
	ResolvePrincipal(context.Context, string) (rbac.Principal, error)
}

type DB interface {
	Query(context.Context, rhiza.QueryRequest) (rhiza.QueryResponse, error)
	Execute(context.Context, rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error)
}

type Handler struct {
	identity IdentityStore
	rbac     RBACStore
	pamToken string
	nssToken string
	db       DB
}

func New(pamToken, nssToken string, identityStore IdentityStore, rbacStore RBACStore, db DB) (*Handler, error) {
	if len(pamToken) < 32 {
		return nil, errors.New("PAM token must be at least 32 bytes")
	}
	if nssToken != "" && len(nssToken) < 32 {
		return nil, errors.New("NSS token must be at least 32 bytes")
	}
	if identityStore == nil || rbacStore == nil || db == nil {
		return nil, errors.New("PAM stores are required")
	}
	return &Handler{identity: identityStore, rbac: rbacStore, pamToken: pamToken, nssToken: nssToken, db: db}, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	kind := h.authorize(r)
	if kind == "" {
		h.write(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	switch r.URL.Path {
	case "/pam/preflight":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			h.write(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		h.write(w, http.StatusOK, map[string]any{"version": 1, "login": "/pam/login"})
	case "/pam/login":
		if kind != "pam" {
			h.write(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			h.write(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		h.login(w, r)
	case "/pam/getent":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			h.write(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		h.getent(w, r)
	default:
		h.write(w, http.StatusNotFound, map[string]any{"error": "not found"})
	}
}

func (h *Handler) authorize(r *http.Request) string {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return ""
	}
	presented := strings.TrimPrefix(header, "Bearer ")
	if len(presented) == len(h.pamToken) && subtle.ConstantTimeCompare([]byte(presented), []byte(h.pamToken)) == 1 {
		return "pam"
	}
	if h.nssToken != "" && len(presented) == len(h.nssToken) && subtle.ConstantTimeCompare([]byte(presented), []byte(h.nssToken)) == 1 {
		return "nss"
	}
	return ""
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type pamUser struct {
	Subject string   `json:"subject"`
	Name    string   `json:"name"`
	Email   string   `json:"email"`
	Groups  []string `json:"groups"`
}

func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Content-Type") != "application/json" {
		h.write(w, http.StatusBadRequest, map[string]any{"error": "invalid request"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request loginRequest
	if err := decoder.Decode(&request); err != nil || request.Username == "" || request.Password == "" {
		h.write(w, http.StatusBadRequest, map[string]any{"error": "invalid request"})
		return
	}
	auth, err := h.identity.Authenticate(r.Context(), request.Username, []byte(request.Password))
	if err != nil || auth.Subject == "" {
		h.write(w, http.StatusUnauthorized, map[string]any{"error": "invalid credentials"})
		return
	}
	principal, err := h.rbac.ResolvePrincipal(r.Context(), auth.Subject)
	if err != nil {
		h.write(w, http.StatusServiceUnavailable, map[string]any{"error": "unavailable"})
		return
	}
	if !hasRole(principal, pamRole) {
		h.write(w, http.StatusForbidden, map[string]any{"error": "not a PAM account"})
		return
	}
	profile, err := h.identity.AccountProfileBySubject(r.Context(), auth.Subject)
	if err != nil {
		h.write(w, http.StatusServiceUnavailable, map[string]any{"error": "unavailable"})
		return
	}
	name := profile.PreferredUsername
	if name == "" {
		name = profile.Username
	}
	groups := make([]string, 0, len(principal.Groups))
	for _, group := range principal.Groups {
		groups = append(groups, group.Name)
	}
	h.write(w, http.StatusOK, map[string]any{"user": pamUser{Subject: auth.Subject, Name: name, Email: profile.Email, Groups: groups}})
}

type getentRequest struct {
	Kind string `json:"kind"`
}

type passwdEntry struct {
	Name  string `json:"name"`
	UID   int64  `json:"uid"`
	GID   int64  `json:"gid"`
	Gecos string `json:"gecos"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
}

type groupEntry struct {
	Name    string   `json:"name"`
	GID     int64    `json:"gid"`
	Members []string `json:"members"`
}

func (h *Handler) getent(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Content-Type") != "application/json" {
		h.write(w, http.StatusBadRequest, map[string]any{"error": "invalid request"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request getentRequest
	if err := decoder.Decode(&request); err != nil || (request.Kind != "passwd" && request.Kind != "group") {
		h.write(w, http.StatusBadRequest, map[string]any{"error": "invalid request"})
		return
	}
	subjects, err := h.pamSubjects(r.Context())
	if err != nil {
		h.write(w, http.StatusServiceUnavailable, map[string]any{"error": "unavailable"})
		return
	}
	if request.Kind == "passwd" {
		entries := make([]passwdEntry, 0, len(subjects))
		for _, subject := range subjects {
			profile, err := h.identity.AccountProfileBySubject(r.Context(), subject)
			if err != nil {
				continue
			}
			uid, gid, err := h.ensureUserID(r.Context(), subject)
			if err != nil {
				h.write(w, http.StatusServiceUnavailable, map[string]any{"error": "unavailable"})
				return
			}
			name := profile.PreferredUsername
			if name == "" {
				name = profile.Username
			}
			gecos := strings.TrimSpace(profile.GivenName + " " + profile.FamilyName)
			if gecos == "" {
				gecos = profile.Email
			}
			entries = append(entries, passwdEntry{Name: name, UID: uid, GID: gid, Gecos: gecos, Home: "/home/" + name, Shell: "/bin/bash"})
		}
		h.write(w, http.StatusOK, map[string]any{"passwd": entries})
		return
	}
	members := map[string][]string{}
	for _, subject := range subjects {
		principal, err := h.rbac.ResolvePrincipal(r.Context(), subject)
		if err != nil {
			continue
		}
		profile, err := h.identity.AccountProfileBySubject(r.Context(), subject)
		if err != nil {
			continue
		}
		name := profile.PreferredUsername
		if name == "" {
			name = profile.Username
		}
		for _, group := range principal.Groups {
			members[group.Name] = append(members[group.Name], name)
		}
	}
	names := make([]string, 0, len(members))
	for name := range members {
		names = append(names, name)
	}
	sort.Strings(names)
	entries := make([]groupEntry, 0, len(names))
	for _, name := range names {
		gid, err := h.ensureGroupID(r.Context(), name)
		if err != nil {
			h.write(w, http.StatusServiceUnavailable, map[string]any{"error": "unavailable"})
			return
		}
		entries = append(entries, groupEntry{Name: name, GID: gid, Members: members[name]})
	}
	h.write(w, http.StatusOK, map[string]any{"group": entries})
}

func (h *Handler) pamSubjects(ctx context.Context) ([]string, error) {
	rows, err := h.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT u.subject FROM identity_users u
		JOIN identity_authentication_modes m ON m.subject=u.subject AND m.mode='password'
		JOIN rbac_user_roles ur ON ur.subject=u.subject
		JOIN rbac_roles r ON r.id=ur.role_id
		WHERE u.disabled=0 AND r.name=? ORDER BY u.subject LIMIT 1000`, Args: []any{pamRole}, Consistency: rhiza.ConsistencyLinearizable})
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

func (h *Handler) ensureUserID(ctx context.Context, subject string) (int64, int64, error) {
	for attempt := 0; attempt < 4; attempt++ {
		_, err := h.db.Execute(ctx, rhiza.ExecuteRequest{RequestID: pamRequestID(), SQL: `INSERT OR IGNORE INTO pam_directory_ids(subject,uid_number,gid_number)
			SELECT ?, COALESCE((SELECT MAX(uid_number) FROM pam_directory_ids),19999)+1, COALESCE((SELECT MAX(uid_number) FROM pam_directory_ids),19999)+1
			WHERE NOT EXISTS(SELECT 1 FROM pam_directory_ids WHERE subject=?)`, Args: []any{subject, subject}})
		if err != nil {
			continue
		}
		row, err := h.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT uid_number,gid_number FROM pam_directory_ids WHERE subject=?`, Args: []any{subject}, Consistency: rhiza.ConsistencyLinearizable})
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

func (h *Handler) ensureGroupID(ctx context.Context, name string) (int64, error) {
	for attempt := 0; attempt < 4; attempt++ {
		_, err := h.db.Execute(ctx, rhiza.ExecuteRequest{RequestID: pamRequestID(), SQL: `INSERT OR IGNORE INTO pam_group_ids(name,gid_number)
			SELECT ?, COALESCE((SELECT MAX(gid_number) FROM pam_group_ids),39999)+1
			WHERE NOT EXISTS(SELECT 1 FROM pam_group_ids WHERE name=?)`, Args: []any{name, name}})
		if err != nil {
			continue
		}
		row, err := h.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT gid_number FROM pam_group_ids WHERE name=?`, Args: []any{name}, Consistency: rhiza.ConsistencyLinearizable})
		if err == nil && len(row.Rows) == 1 && len(row.Rows[0]) == 1 {
			if gid, ok := row.Rows[0][0].(int64); ok {
				return gid, nil
			}
		}
	}
	return 0, errors.New("PAM group id allocation failed")
}

func pamRequestID() string {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return "pam-id-fallback"
	}
	return "pam-id-" + hex.EncodeToString(raw)
}

func hasRole(principal rbac.Principal, name string) bool {
	for _, role := range principal.Roles {
		if role.Name == name {
			return true
		}
	}
	return false
}

func (h *Handler) write(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
