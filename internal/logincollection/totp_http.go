package logincollection

import (
	"context"
	"net/http"
	"slices"

	"github.com/mrchypark/goauthy/internal/totp"
)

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
			if c, err := r.Cookie(formCSRFCookie); err == nil {
				csrf = c.Value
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
			if _, err := r.Cookie(formCSRFCookie); err != nil {
				h.issueCSRF(w, tableID)
			}
		}
		th.ServeStatus(w, r)
	}
	for _, prefix := range []string{
		"/auth/user-tables/{collection}/totp",
		"/auth/v1/user-tables/{collection}/totp",
	} {
		mux.HandleFunc("GET "+prefix, wrapStatus)
		mux.HandleFunc("DELETE "+prefix, th.ServeDisable)
		mux.HandleFunc("POST "+prefix+"/enroll", th.ServeEnroll)
		mux.HandleFunc("POST "+prefix+"/confirm", th.ServeConfirm)
		mux.HandleFunc("POST "+prefix+"/verify", th.ServeVerify)
		mux.HandleFunc("POST "+prefix+"/disable", th.ServeDisable)
	}
}
