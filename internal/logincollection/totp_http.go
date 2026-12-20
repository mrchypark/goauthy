package logincollection

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/mrchypark/goauthy/internal/totp"
)

type totpCSRFContextKey struct{}

// MountTOTPRoutes mounts both the HTML management page (/auth/user-tables/{collection}/totp*)
// and JSON API endpoints (/auth/v1/user-tables/{collection}/totp*) for service user tables.
func (h *Handler) MountTOTPRoutes(mux *http.ServeMux, store *totp.Store, issuer string) {
	if h == nil || mux == nil || store == nil {
		return
	}
	h.SetTOTPStore(store)
	th := &totp.HTTPHandler{
		Store:      store,
		IssuerPath: h.issuerPath,
		BasePath: func(sc totp.Scope) string {
			return h.basePath(sc.TableID) + "/totp"
		},
		ReturnURL: func(sc totp.Scope) string {
			return h.basePath(sc.TableID) + "/account"
		},
		Resolve: func(r *http.Request) (totp.SessionIdentity, error) {
			tableID := r.PathValue("collection")
			d, err := h.store.PublicDefinition(r.Context(), tableID)
			if err != nil || !slices.Contains(d.AuthMethods, "totp") {
				return totp.SessionIdentity{}, ErrUnauthorized
			}
			user, sessionToken, ok := h.tableSessionUser(r, tableID)
			if !ok {
				return totp.SessionIdentity{}, ErrUnauthorized
			}
			digest, err := tokenDigest(sessionToken)
			if err != nil {
				return totp.SessionIdentity{}, ErrUnauthorized
			}
			csrf := ""
			if c, err := r.Cookie(h.csrfCookieName(tableID)); err == nil && c.Value != "" {
				csrf = c.Value
			} else if v, ok := r.Context().Value(totpCSRFContextKey{}).(string); ok {
				csrf = v
			}
			return totp.SessionIdentity{
				Scope:         totp.TableScope(tableID),
				UserID:        user.ID,
				AccountLabel:  user.Identifier,
				Issuer:        issuer,
				SessionDigest: digest,
				CSRF:          csrf,
			}, nil
		},
		VerifyCSRF: func(r *http.Request, id totp.SessionIdentity) bool {
			return h.sameOriginRequest(r) && h.cookieCSRFValid(r, id.Scope.TableID)
		},
		OnVerified: func(ctx context.Context, id totp.SessionIdentity, _ int64) error {
			d, err := h.store.PublicDefinition(ctx, id.Scope.TableID)
			if err != nil {
				return err
			}
			_, err = h.store.RecordTOTPMFAEvidence(ctx, id.Scope.TableID, id.UserID, id.SessionDigest, directSessionMFAClientID, directSessionMFAPurpose, d.Revision)
			if err != nil {
				return err
			}
			return h.store.ActivateDirectSessionMFAFromBinding(ctx, id.Scope.TableID, id.UserID, id.SessionDigest, directSessionMFAClientID, directSessionMFAPurpose, d.Revision)
		},
	}

	wrapStatus := func(w http.ResponseWriter, r *http.Request) {
		h.securityHeaders(w)
		if tableID := r.PathValue("collection"); tableID != "" && r.Method == http.MethodGet {
			if c, err := r.Cookie(h.csrfCookieName(tableID)); err != nil || c.Value == "" {
				token := h.issueCSRF(w, tableID)
				r = r.WithContext(context.WithValue(r.Context(), totpCSRFContextKey{}, token))
			}
		}
		th.ServeStatus(w, r)
	}
	wrapHeader := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			h.securityHeaders(w)
			next(w, r)
		}
	}
	wrapLimited := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			h.securityHeaders(w)
			jsonResp := strings.Contains(r.Header.Get("Accept"), "application/json") || strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")
			if !h.allowAttempt(w, r, false, jsonResp) {
				return
			}
			next(w, r)
		}
	}
	for _, prefix := range []string{
		"/auth/user-tables/{collection}/totp",
		"/auth/v1/user-tables/{collection}/totp",
	} {
		mux.HandleFunc("GET "+prefix, wrapStatus)
		mux.HandleFunc("DELETE "+prefix, wrapLimited(th.ServeDisable))
		mux.HandleFunc("POST "+prefix+"/enroll", wrapHeader(th.ServeEnroll))
		mux.HandleFunc("POST "+prefix+"/confirm", wrapLimited(th.ServeConfirm))
		mux.HandleFunc("POST "+prefix+"/verify", wrapLimited(th.ServeVerify))
		mux.HandleFunc("POST "+prefix+"/disable", wrapLimited(th.ServeDisable))
		mux.HandleFunc("POST "+prefix+"/mfa", h.DirectTOTPMFA)
	}
}
