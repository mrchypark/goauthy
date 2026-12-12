package logincollection

import (
	"context"
	"net/http"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

const reauthTTL = 5 * time.Minute

const activeTableSession = `token_digest=? AND collection_id=? AND user_id=? AND revoked_at_unix_ms IS NULL AND expires_at_unix_ms>?
	AND EXISTS (SELECT 1 FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id
		WHERE u.id=login_collection_sessions.user_id AND d.id=login_collection_sessions.collection_id AND u.disabled=0 AND d.enabled=1)`

func (s *Store) hasReauth(ctx context.Context, collectionID, userID, sessionDigest string) bool {
	now := s.now().UTC().UnixMilli()
	result, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:  "SELECT 1 FROM login_collection_sessions WHERE " + activeTableSession + " AND reauth_until_unix_ms>?",
		Args: []any{sessionDigest, collectionID, userID, now, now}, Consistency: rhiza.ConsistencyLinearizable,
	})
	return err == nil && len(result.Rows) == 1
}

func reauthGrant(collectionID, userID, sessionDigest string, now time.Time) rhiza.SQLStatement {
	one := int64(1)
	return rhiza.SQLStatement{
		SQL:                  "UPDATE login_collection_sessions SET reauth_until_unix_ms=? WHERE " + activeTableSession,
		Args:                 []any{now.Add(reauthTTL).UnixMilli(), sessionDigest, collectionID, userID, now.UnixMilli()},
		ExpectedRowsAffected: &one,
	}
}

func (s *Store) grantReauth(ctx context.Context, collectionID, userID, sessionDigest string) error {
	_, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID:  "table-reauth-" + randomID(),
		Statements: []rhiza.SQLStatement{reauthGrant(collectionID, userID, sessionDigest, s.now().UTC())},
	})
	return err
}

func (s *Store) grantPasswordReauth(ctx context.Context, collectionID, userID, sessionDigest, verifiedPHC string) error {
	grant := reauthGrant(collectionID, userID, sessionDigest, s.now().UTC())
	grant.SQL += " AND EXISTS (SELECT 1 FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id WHERE u.id=? AND u.collection_id=? AND u.password_phc=? AND EXISTS(SELECT 1 FROM json_each(d.auth_methods_json) m WHERE m.value='password'))"
	grant.Args = append(grant.Args, userID, collectionID, verifiedPHC)
	_, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID:  "table-reauth-" + randomID(),
		Statements: []rhiza.SQLStatement{grant},
	})
	return err
}

func (s *Store) grantEmailReauth(ctx context.Context, collectionID, userID, sessionDigest, verifiedIdentifier string) error {
	grant := reauthGrant(collectionID, userID, sessionDigest, s.now().UTC())
	grant.SQL += " AND EXISTS (SELECT 1 FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id WHERE u.id=? AND u.collection_id=? AND u.identifier=? AND u.email_verified=1 AND EXISTS(SELECT 1 FROM json_each(d.auth_methods_json) m WHERE m.value='email_otp'))"
	grant.Args = append(grant.Args, userID, collectionID, verifiedIdentifier)
	_, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID:  "table-reauth-" + randomID(),
		Statements: []rhiza.SQLStatement{grant},
	})
	return err
}

func (s *Store) grantAPIKeyReauth(ctx context.Context, collectionID, userID, sessionDigest, verifiedDigest string) error {
	grant := reauthGrant(collectionID, userID, sessionDigest, s.now().UTC())
	grant.SQL += " AND EXISTS (SELECT 1 FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id WHERE u.id=? AND u.collection_id=? AND u.api_key_digest=? AND EXISTS(SELECT 1 FROM json_each(d.auth_methods_json) m WHERE m.value='api_key'))"
	grant.Args = append(grant.Args, userID, collectionID, verifiedDigest)
	_, err := storage.Execute(ctx, s.db, rhiza.ExecuteRequest{
		RequestID:  "table-reauth-" + randomID(),
		Statements: []rhiza.SQLStatement{grant},
	})
	return err
}

func reauthEmailOTPSubject(sessionDigest, identifier string) string {
	return "user-table:reauth:" + sessionDigest + ":" + identifier
}

func consumeReauth(collectionID, userID, sessionDigest string, now time.Time) rhiza.SQLStatement {
	one := int64(1)
	return rhiza.SQLStatement{
		SQL:                  "UPDATE login_collection_sessions SET reauth_until_unix_ms=0 WHERE " + activeTableSession + " AND reauth_until_unix_ms>?",
		Args:                 []any{sessionDigest, collectionID, userID, now.UnixMilli(), now.UnixMilli()},
		ExpectedRowsAffected: &one,
	}
}

func (h *Handler) Reauthenticate(w http.ResponseWriter, r *http.Request) {
	h.securityHeaders(w)
	collectionID := r.PathValue("collection")
	user, digest, ok := h.authenticatedWebAuthnUser(w, r, collectionID)
	if !ok || !h.allowAttempt(w, r, false, true) {
		return
	}
	var in struct {
		Method   string `json:"method"`
		Password string `json:"password"`
		APIKey   string `json:"api_key"`
		Code     string `json:"code"`
		SendCode bool   `json:"send_code"`
	}
	if err := decodeJSON(w, r, &in); err != nil {
		h.writeStoreError(w, ErrInvalid)
		return
	}
	ctx := r.Context()
	if in.Method == "email_otp" {
		if _, err := h.store.emailOTPDefinition(ctx, collectionID); err != nil {
			h.writeStoreError(w, ErrUnauthorized)
			return
		}
		verified, err := h.store.VerifiedEmailUser(ctx, collectionID, user.ID)
		if err != nil {
			h.writeStoreError(w, ErrUnauthorized)
			return
		}
		subject := reauthEmailOTPSubject(digest, verified.Identifier)
		if in.SendCode {
			if err := h.store.emailOTP.SendOTPForSubject(ctx, subject, verified.Identifier, preferredLanguage(r), h.store.now().UTC().Add(emailOTPTTL)); err != nil {
				h.writeStoreError(w, err)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			return
		}
		valid, err := h.store.emailOTP.VerifyOTPCode(ctx, subject, in.Code)
		if err != nil || !valid {
			h.writeStoreError(w, ErrUnauthorized)
			return
		}
		h.completeEmailReauth(w, r, collectionID, user.ID, digest, verified.Identifier)
		return
	}
	var verified User
	var verifiedPHC string
	var verifiedAPIKeyDigest string
	var err error
	switch in.Method {
	case "password":
		verified, verifiedPHC, err = h.store.verifyPasswordForLogin(ctx, collectionID, user.Identifier, in.Password)
	case "api_key":
		verified, verifiedAPIKeyDigest, err = h.store.verifyAPIKey(ctx, collectionID, user.Identifier, in.APIKey)
	default:
		err = ErrInvalid
	}
	if err != nil || verified.ID != user.ID {
		h.writeStoreError(w, ErrUnauthorized)
		return
	}
	if in.Method == "password" {
		h.completePasswordReauth(w, r, collectionID, user.ID, digest, verifiedPHC)
		return
	}
	if in.Method == "api_key" {
		h.completeAPIKeyReauth(w, r, collectionID, user.ID, digest, verifiedAPIKeyDigest)
		return
	}
	h.completeReauth(w, r, collectionID, user.ID, digest)
}

func (h *Handler) completeReauth(w http.ResponseWriter, r *http.Request, collectionID, userID, digest string) {
	if err := h.store.grantReauth(r.Context(), collectionID, userID, digest); err != nil {
		h.writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) completePasswordReauth(w http.ResponseWriter, r *http.Request, collectionID, userID, digest, verifiedPHC string) {
	if err := h.store.grantPasswordReauth(r.Context(), collectionID, userID, digest, verifiedPHC); err != nil {
		h.writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) completeAPIKeyReauth(w http.ResponseWriter, r *http.Request, collectionID, userID, digest, verifiedDigest string) {
	if err := h.store.grantAPIKeyReauth(r.Context(), collectionID, userID, digest, verifiedDigest); err != nil {
		h.writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) completeEmailReauth(w http.ResponseWriter, r *http.Request, collectionID, userID, digest, verifiedIdentifier string) {
	if err := h.store.grantEmailReauth(r.Context(), collectionID, userID, digest, verifiedIdentifier); err != nil {
		h.writeStoreError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
