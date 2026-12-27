package logincollection

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/device"
	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/storage"
)

const deviceContinuationCookie = "goauthy_table_device_return_"

// DeviceVerificationHandler keeps review within the table cookie path. The
// shared device handler still owns the reviewed-code CSRF and decision rules.
func (h *Handler) DeviceVerificationHandler(store *device.Store, handler *device.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.securityHeaders(w)
		tableID := r.PathValue("collection")
		d, err := h.store.PublicDefinition(r.Context(), tableID)
		if err != nil || !d.OIDCEnabled {
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodPost && !h.sameOriginRequest(r) {
			http.Error(w, "Invalid verification request", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		code := ""
		if r.Method == http.MethodGet {
			query, err := url.ParseQuery(r.URL.RawQuery)
			isDone := len(query) == 1 && len(query["done"]) == 1 && query.Get("done") == "1"
			if err != nil || len(query) > 1 || (len(query) == 1 && !isDone && len(query["user_code"]) != 1) {
				http.Error(w, "Invalid verification request", http.StatusBadRequest)
				return
			}
			if !isDone {
				code = device.NormalizeUserCode(query.Get("user_code"))
			}
		} else {
			if r.URL.RawQuery != "" {
				http.Error(w, "Invalid verification request", http.StatusBadRequest)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
			if err := r.ParseForm(); err != nil || len(r.PostForm["user_code"]) != 1 {
				http.Error(w, "Invalid verification request", http.StatusBadRequest)
				return
			}
			code = device.NormalizeUserCode(r.PostForm.Get("user_code"))
		}
		var review device.Review
		if code != "" {
			if !h.allowAttempt(w, r, false, false) {
				return
			}
			review, err = store.Review(r.Context(), code, time.Now().UTC())
			if err != nil || review.UserTableID != tableID {
				http.Error(w, "This code is unavailable", http.StatusBadRequest)
				return
			}
		} else if r.Method == http.MethodPost {
			http.Error(w, "Invalid verification request", http.StatusBadRequest)
			return
		}
		session, ok := h.deviceTableSession(r, tableID)
		if !ok {
			if r.Method != http.MethodGet {
				http.Error(w, "Authentication required", http.StatusForbidden)
				return
			}
			value := code
			if value == "" {
				value = "entry"
			}
			http.SetCookie(w, &http.Cookie{Name: deviceContinuationCookie + tableID, Value: value, Path: h.cookiePath(tableID), MaxAge: 600, Secure: h.secureCookies, HttpOnly: true, SameSite: http.SameSiteLaxMode})
			h.redirect(w, r, h.basePath(tableID)+"/login")
			return
		}
		verified := false
		if code != "" {
			_, err = h.store.CurrentMFAAuthentication(r.Context(), tableID, session.UserID, session.ID, review.ClientID, "device_approve", d.Revision)
			verified = err == nil
			if err == ErrUnauthorized {
				err = nil
			}
			if err != nil {
				http.Error(w, "Authentication unavailable", http.StatusServiceUnavailable)
				return
			}
			if review.ForceMFA && !verified {
				h.deviceMFARequired(w, r, d, review, session, code)
				return
			}
		}
		subject := device.AuthenticatedSubject{TableID: tableID, TableSessionID: session.ID, TableSubject: oauth.UserTableSubject(tableID, session.UserID), MFAVerified: verified}
		subject.SessionGuard = func() (string, []any) {
			now := h.store.now().UTC().UnixMilli()
			sql := `EXISTS(SELECT 1 FROM login_collection_sessions s JOIN login_collection_users u ON u.collection_id=s.collection_id AND u.id=s.user_id JOIN login_collection_definitions d ON d.id=s.collection_id WHERE s.token_digest=? AND s.collection_id=? AND s.user_id=? AND s.revoked_at_unix_ms IS NULL AND s.expires_at_unix_ms>? AND u.disabled=0 AND d.enabled=1 AND d.revision=?)`
			args := []any{session.ID, tableID, session.UserID, now, d.Revision}
			if review.ForceMFA || verified {
				evidenceSQL, evidenceArgs := storage.UserTableMFAAuthenticationGuard(tableID, session.UserID, session.ID, review.ClientID, "device_approve", d.Revision, now)
				sql += " AND (" + evidenceSQL + ")"
				args = append(args, evidenceArgs...)
			}
			return sql, args
		}
		forwarded := device.WithAuthenticatedSubject(r.Clone(r.Context()), subject)
		copiedURL := *r.URL
		copiedURL.Path = "/oidc/device/verify"
		forwarded.URL = &copiedURL
		handler.ServeHTTP(w, forwarded)
	}
}

// DeviceAccountPage resumes only a pending same-table review after the existing
// login methods return to the account page. It never approves a device.
func (h *Handler) DeviceAccountPage(store *device.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tableID := r.PathValue("collection")
		if values := r.URL.Query()["device_return"]; len(values) == 1 && values[0] == "cancel" {
			http.SetCookie(w, &http.Cookie{Name: deviceContinuationCookie + tableID, Value: "", Path: h.cookiePath(tableID), MaxAge: -1, Secure: h.secureCookies, HttpOnly: true, SameSite: http.SameSiteLaxMode})
			forwarded := r.Clone(r.Context())
			copiedURL := *r.URL
			query := r.URL.Query()
			query.Del("device_return")
			copiedURL.RawQuery = query.Encode()
			forwarded.URL = &copiedURL
			h.AccountPage(w, forwarded)
			return
		}
		if cookie, err := r.Cookie(deviceContinuationCookie + tableID); err == nil {
			http.SetCookie(w, &http.Cookie{Name: cookie.Name, Value: "", Path: h.cookiePath(tableID), MaxAge: -1, Secure: h.secureCookies, HttpOnly: true, SameSite: http.SameSiteLaxMode})
			if _, ok := h.deviceTableSession(r, tableID); ok {
				code := device.NormalizeUserCode(cookie.Value)
				target := h.basePath(tableID) + "/device/verify"
				valid := cookie.Value == "entry"
				if !valid {
					review, err := store.Review(r.Context(), code, time.Now().UTC())
					valid = err == nil && review.UserTableID == tableID
					target += "?user_code=" + url.QueryEscape(device.FormatUserCode(code))
				}
				if valid && !strings.ContainsAny(code, "\r\n") {
					h.redirect(w, r, target)
					return
				}
			}
		}
		h.AccountPage(w, r)
	}
}

func (h *Handler) deviceTableSession(r *http.Request, tableID string) (OIDCTableSession, bool) {
	cookies := r.CookiesNamed(h.sessionCookieName(tableID))
	if len(cookies) != 1 {
		return OIDCTableSession{}, false
	}
	session, err := h.store.OIDCTableSession(r.Context(), tableID, cookies[0].Value)
	return session, err == nil && session.UserID != "" && session.ID != ""
}
