// Package pamhttp exposes the server side of host authentication for a PAM
// module. A deployment token authenticates the host agent; the account still
// needs the goauthy_pam role and a local password.
package pamhttp

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/rbac"
)

const pamRole = "goauthy_pam"

type IdentityStore interface {
	Authenticate(context.Context, string, []byte) (identity.Authentication, error)
	AccountProfileBySubject(context.Context, string) (identity.AccountProfile, error)
}

type RBACStore interface {
	ResolvePrincipal(context.Context, string) (rbac.Principal, error)
}

type Handler struct {
	identity IdentityStore
	rbac     RBACStore
	token    string
}

func New(token string, identityStore IdentityStore, rbacStore RBACStore) (*Handler, error) {
	if len(token) < 32 {
		return nil, errors.New("PAM token must be at least 32 bytes")
	}
	if identityStore == nil || rbacStore == nil {
		return nil, errors.New("PAM stores are required")
	}
	return &Handler{identity: identityStore, rbac: rbacStore, token: token}, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !h.authorized(r) {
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
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			h.write(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		h.login(w, r)
	default:
		h.write(w, http.StatusNotFound, map[string]any{"error": "not found"})
	}
}

func (h *Handler) authorized(r *http.Request) bool {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return false
	}
	presented := strings.TrimPrefix(header, "Bearer ")
	if len(presented) != len(h.token) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(presented), []byte(h.token)) == 1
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
