package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"

	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/rhiza"
	"github.com/ory/fosite"
)

var ErrResourceAuthorization = errors.New("resource authorization failed")

// AuthorizeUserResource validates a human bearer access token and returns an
// SQL guard suitable for the same Rhiza mutation that changes the resource.
func (s *Server) AuthorizeUserResource(r *http.Request, requiredScope, requiredAudience string) (string, func() (string, []any), error) {
	subject, _, authority, err := s.authorizeResource(r, requiredScope, requiredAudience, false)
	return subject, authority, err
}

// AuthorizeUserResourceClient validates a human bearer token for a resource
// scope and audience, returning the authenticated subject, OAuth client ID,
// and SQL authority predicate. Machine (client_credentials) tokens are rejected.
func (s *Server) AuthorizeUserResourceClient(r *http.Request, requiredScope, requiredAudience string) (string, string, func() (string, []any), error) {
	return s.authorizeResource(r, requiredScope, requiredAudience, false)
}

// AuthorizeConnectionUse validates a human bearer or DPoP-bound token-exchange
// token for a connection use operation and returns the authenticated subject,
// client, and SQL guard.
func (s *Server) AuthorizeConnectionUse(r *http.Request, requiredAudience string) (string, string, func() (string, []any), error) {
	if r == nil {
		logConnectionUseAuthorizationFailure("request", nil)
		return "", "", nil, ErrResourceAuthorization
	}
	if len(r.Header.Values("Cookie")) != 0 {
		logConnectionUseAuthorizationFailure("cookie_header", nil)
		return "", "", nil, ErrResourceAuthorization
	}
	subject, clientID, authority, _, err := s.authorizeResourceWithStatus(r, "goauthy.connections.use", requiredAudience, true)
	return subject, clientID, authority, err
}

// AuthorizeConnectionUseHTTP validates connection-use authorization and writes
// RFC 9449 / RFC 6750 401 or 503 responses directly on failure.
func (s *Server) AuthorizeConnectionUseHTTP(w http.ResponseWriter, r *http.Request, requiredAudience string) (string, string, func() (string, []any), bool) {
	if r == nil {
		logConnectionUseAuthorizationFailure("request", nil)
		writeConnectionUseAuthError(w, http.StatusUnauthorized, "Bearer", "unauthorized")
		return "", "", nil, false
	}
	if len(r.Header.Values("Cookie")) != 0 {
		logConnectionUseAuthorizationFailure("cookie_header", nil)
		writeConnectionUseAuthError(w, http.StatusUnauthorized, "Bearer", "unauthorized")
		return "", "", nil, false
	}
	subject, clientID, authority, authErr, err := s.authorizeResourceWithStatus(r, "goauthy.connections.use", requiredAudience, true)
	if err == nil {
		return subject, clientID, authority, true
	}
	if isUnavailableErr(authErr) {
		writeConnectionUseAuthError(w, http.StatusServiceUnavailable, "", "temporarily_unavailable")
		return "", "", nil, false
	}
	switch {
	case errors.Is(authErr, errDPoPInvalidProof), errors.Is(authErr, errDPoPReplay):
		writeConnectionUseAuthError(w, http.StatusUnauthorized, `DPoP algs="ES256" error="invalid_dpop_proof"`, "unauthorized")
	case errors.Is(authErr, errDPoPInvalidToken):
		writeConnectionUseAuthError(w, http.StatusUnauthorized, `DPoP algs="ES256" error="invalid_token"`, "unauthorized")
	default:
		writeConnectionUseAuthError(w, http.StatusUnauthorized, "Bearer", "unauthorized")
	}
	return "", "", nil, false
}

func writeConnectionUseAuthError(w http.ResponseWriter, status int, wwwAuthenticate, code string) {
	if w == nil {
		return
	}
	if wwwAuthenticate != "" {
		w.Header().Set("WWW-Authenticate", wwwAuthenticate)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func logConnectionUseAuthorizationFailure(stage string, err error) {
	slog.Error("connection use authorization rejected", "stage", stage, "error_class", resourceAuthorizationErrorClass(err))
}

func resourceAuthorizationErrorClass(err error) string {
	switch {
	case err == nil:
		return "rejected"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, rhiza.ErrCommitUnknown):
		return "commit_unknown"
	case errors.Is(err, rhiza.ErrNotReady):
		return "node_not_ready"
	case errors.Is(err, rhiza.ErrQuorumUnavailable):
		return "quorum_unavailable"
	case errors.Is(err, rhiza.ErrDurabilityUnavailable):
		return "durability_unavailable"
	default:
		return "unknown"
	}
}

// AuthorizeConnectionHandoff validates a human bearer token for a connection
// handoff and returns the owner, requester client, and current SQL guard.
func (s *Server) AuthorizeConnectionHandoff(r *http.Request, requiredAudience string) (string, string, func() (string, []any), error) {
	if r == nil || len(r.Header.Values("Cookie")) != 0 {
		return "", "", nil, ErrResourceAuthorization
	}
	return s.authorizeResource(r, "goauthy.connections.write", requiredAudience, false)
}

func (s *Server) authorizeResource(r *http.Request, requiredScope, requiredAudience string, connectionUse bool) (string, string, func() (string, []any), error) {
	subject, clientID, authority, _, err := s.authorizeResourceWithStatus(r, requiredScope, requiredAudience, connectionUse)
	return subject, clientID, authority, err
}

func (s *Server) authorizeResourceWithStatus(r *http.Request, requiredScope, requiredAudience string, connectionUse bool) (string, string, func() (string, []any), error, error) {
	reject := func(stage string, cause error) (string, string, func() (string, []any), error, error) {
		if connectionUse {
			logConnectionUseAuthorizationFailure(stage, cause)
		}
		return "", "", nil, cause, ErrResourceAuthorization
	}
	if s == nil || s.store == nil || s.accessTokens == nil || r == nil || requiredAudience == "" || (!connectionUse && !resourceScopeAllowed(requiredScope)) || (connectionUse && requiredScope != "goauthy.connections.use") {
		return reject("configuration", nil)
	}
	scheme, raw, ok := authorizationToken(r)
	if !ok || (!sameAuthorizationScheme(scheme, "Bearer") && !(connectionUse && sameAuthorizationScheme(scheme, "DPoP"))) {
		return reject("bearer_header", errDPoPInvalidToken)
	}
	signature := s.accessTokens.AccessTokenSignature(r.Context(), raw)
	if signature == "" {
		return reject("token_signature", nil)
	}
	request, err := s.store.GetAccessTokenSession(r.Context(), signature, &fosite.DefaultSession{})
	if err != nil {
		return reject("token_session_lookup", err)
	}
	if err := s.accessTokens.ValidateAccessToken(r.Context(), request, raw); err != nil {
		return reject("token_validation", err)
	}
	audiences, audienceErr := accessResourceAudiences(request)
	jkt := sessionDPoPJKT(request.GetSession())
	if audienceErr != nil || request.GetSession() == nil || request.GetGrantedScopes().Has(requiredScope) == false || !containsAccessAudience(audiences, requiredAudience) {
		return reject("token_claims", audienceErr)
	}
	grantType := request.GetRequestForm().Get("grant_type")
	if grantType == "client_credentials" && connectionUse && r.Pattern == "POST /auth/v1/connection-grants/{grant_id}/credential" && r.Method == http.MethodPost && sameAuthorizationScheme(scheme, "Bearer") && jkt == "" && len(r.Header.Values("DPoP")) == 0 {
		managed, ok := request.GetClient().(*clients.Client)
		if !ok || !managed.Confidential || len(audiences) != 1 {
			return reject("workload_client", nil)
		}
		owner, guard, err := s.workloadGrantAuthority(r.Context(), managed, signature, r.PathValue("grant_id"), requiredAudience)
		if err != nil {
			return reject("workload_consent", err)
		}
		return owner, managed.ID, guard, nil, nil
	}
	if request.GetSession().GetSubject() == "" || grantType == "client_credentials" || (!connectionUse && grantType == TokenExchangeGrantType) {
		return reject("grant_type", nil)
	}
	if connectionUse {
		if grantType == TokenExchangeGrantType {
			if jkt == "" || !sameAuthorizationScheme(scheme, "DPoP") {
				return reject("dpop_binding", errDPoPInvalidToken)
			}
		} else if jkt != "" || !sameAuthorizationScheme(scheme, "Bearer") {
			return reject("bearer_binding", errDPoPInvalidToken)
		}
	} else if jkt != "" {
		return reject("token_claims", nil)
	}
	session, ok := request.GetSession().(*fosite.DefaultSession)
	if !ok || session.Extra != nil && session.Extra["act"] != nil {
		return reject("actor_claim", nil)
	}
	clientID, subject := request.GetClient().GetID(), request.GetSession().GetSubject()
	needMFA := connectionUse && s.store.forceMFA(request.GetClient())
	var (
		accountErr error
		mfaOK      bool
		mfaErr     error
		policy     ClientGroupPolicy
		policySet  bool
		policyErr  error
		wg         sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		accountErr = s.store.validateTokenAccounts(r.Context(), request)
	}()
	go func() {
		defer wg.Done()
		policy, policySet, policyErr = s.clientGroupPolicy(r.Context(), clientID)
	}()
	if needMFA {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mfaOK, mfaErr = s.hasConnectionUseMFA(r.Context(), request, session)
		}()
	}
	wg.Wait()
	if accountErr != nil {
		return reject("token_accounts", accountErr)
	}
	if needMFA {
		if mfaErr != nil {
			return reject("force_mfa_lookup", mfaErr)
		}
		if !mfaOK {
			return reject("force_mfa", nil)
		}
	}
	if policyErr != nil {
		return reject("client_group_policy", policyErr)
	}
	var cachedPrincipal *PrincipalClaims
	if policySet && policy.Prefix != "" {
		principal, principalErr := s.currentPrincipal(r.Context(), subject)
		if principalErr != nil {
			return reject("current_principal", principalErr)
		}
		if enforceClientGroupPolicy(principal, policy) != nil {
			return reject("client_group_membership", nil)
		}
		cachedPrincipal = &principal
	}
	if connectionUse {
		if dpopErr := s.verifyDPoPResourceRequestWithOptions(r.Context(), r, request, raw, false); dpopErr != nil {
			return reject("dpop_resource", dpopErr)
		}
	}
	if isUserTableSubject(subject) {
		authority, err := s.tableResourceAuthority(r.Context(), request, signature, requiredScope, requiredAudience, cachedPrincipal)
		if err != nil {
			return reject("table_authority", err)
		}
		return subject, clientID, authority, nil, nil
	}
	managed, managedOK := request.GetClient().(*clients.Client)
	guard := `EXISTS (SELECT 1 FROM oauth_access_tokens at JOIN oauth_token_requests tr ON tr.signature=at.signature
		WHERE at.signature=? AND at.client_id=? AND at.expires_at_unix_ms>? AND
		json_extract(tr.request_json,'$.subject')=? AND EXISTS (SELECT 1 FROM identity_users u WHERE u.subject=? AND u.disabled=0 AND (u.user_expires_at_unix_ms IS NULL OR u.user_expires_at_unix_ms>?)) AND
		EXISTS (SELECT 1 FROM json_each(at.granted_scopes) WHERE value=?) AND
		EXISTS (SELECT 1 FROM json_each(at.granted_audience) WHERE value=?) AND
		((json_extract(tr.request_json,'$.extra.goauthy_oidc_session_id') IS NULL) OR EXISTS (SELECT 1 FROM browser_sessions bs WHERE bs.token_digest=json_extract(tr.request_json,'$.extra.goauthy_oidc_session_id') AND bs.subject=? AND bs.revoked_at_unix_ms IS NULL AND bs.expires_at_unix_ms>?)) AND
		%s
		((json_extract(tr.request_json,'$.managed_client') IS NULL AND NOT EXISTS (SELECT 1 FROM managed_oauth_clients mc0 WHERE mc0.id=at.client_id) AND (EXISTS (SELECT 1 FROM dynamic_oauth_clients dc WHERE dc.client_id=at.client_id) OR at.client_id=?)) OR
		 (json_extract(tr.request_json,'$.managed_client') IS NOT NULL AND EXISTS (SELECT 1 FROM managed_oauth_clients mc WHERE mc.id=at.client_id AND mc.generation=? AND mc.enabled=1 AND mc.deleted=0))) )`
	managedGeneration := ""
	if managedOK {
		managedGeneration = managed.Generation
	}
	policySQL := ""
	policyArgs := []any{}
	if policySet {
		if policy.managedClient {
			policySQL = `EXISTS (SELECT 1 FROM managed_oauth_clients p WHERE p.id=at.client_id AND p.revision=? AND p.enabled=1 AND p.deleted=0)`
			policyArgs = append(policyArgs, policy.Revision)
			if policy.Prefix != "" {
				policySQL += ` AND EXISTS (SELECT 1 FROM rbac_user_groups ug JOIN rbac_groups g ON g.id=ug.group_id WHERE ug.subject=? AND substr(g.name,1,?)=?)`
				policyArgs = append(policyArgs, subject, len(policy.Prefix), policy.Prefix)
			}
		} else if policy.Revision == 0 {
			policySQL = `NOT EXISTS (SELECT 1 FROM bootstrap_client_login_restrictions WHERE client_id=at.client_id)`
		} else {
			policySQL = `EXISTS (SELECT 1 FROM bootstrap_client_login_restrictions p WHERE p.client_id=at.client_id AND p.restrict_group_prefix IS ? AND p.revision=?)`
			var prefix any
			if policy.Prefix != "" {
				prefix = policy.Prefix
			}
			policyArgs = append(policyArgs, prefix, policy.Revision)
			if policy.Prefix != "" {
				policySQL += ` AND EXISTS (SELECT 1 FROM rbac_user_groups ug JOIN rbac_groups g ON g.id=ug.group_id WHERE ug.subject=? AND substr(g.name,1,?)=?)`
				policyArgs = append(policyArgs, subject, len(policy.Prefix), policy.Prefix)
			}
		}
		policySQL += " AND "
	}
	guard = fmt.Sprintf(guard, policySQL)
	bootstrapID := ""
	if s.store.client != nil {
		bootstrapID = s.store.client.GetID()
	}
	return subject, clientID, func() (string, []any) {
		now := s.store.now().UTC().UnixMilli()
		args := []any{signature, clientID, now, subject, subject, now, requiredScope, requiredAudience, subject, now}
		args = append(args, policyArgs...)
		args = append(args, bootstrapID, managedGeneration)
		return guard, args
	}, nil, nil
}

func (s *Server) hasConnectionUseMFA(ctx context.Context, request fosite.Requester, session *fosite.DefaultSession) (bool, error) {
	if session == nil || session.Extra == nil {
		return false, nil
	}
	if isDevice, _ := session.Extra[deviceOIDCExtra].(bool); isDevice {
		if mfa, ok := session.Extra[deviceMFAVerifiedExtra].(bool); ok {
			return mfa, nil
		}
		if s == nil || s.store == nil || s.store.db == nil {
			return false, nil
		}
		q, err := s.store.db.Query(ctx, rhiza.QueryRequest{
			SQL:         `SELECT mfa_verified FROM oauth_device_grants WHERE token_request_id=? AND client_id=?`,
			Args:        []any{request.GetID(), request.GetClient().GetID()},
			Consistency: rhiza.ConsistencyLinearizable,
		})
		if err != nil {
			return false, err
		}
		return len(q.Rows) == 1 && len(q.Rows[0]) == 1 && q.Rows[0][0] == int64(1), nil
	}
	authMethod, _ := session.Extra[oidcAuthMethodExtra].(string)
	return oidcAMR(authMethod) == oidcAuthMethodMFA, nil
}

func resourceScopeAllowed(scope string) bool {
	return scope == "goauthy.connections.read" || scope == "goauthy.connections.write" || scope == "goauthy.connections.secret.write" || scope == "goauthy.providers.read" || scope == "goauthy.providers.write"
}

// tableResourceAuthority preserves the source session and table-local permission
// snapshot through the resource mutation, including changes after token lookup.
func (s *Server) tableResourceAuthority(ctx context.Context, request fosite.Requester, signature, scope, audience string, cachedPrincipal *PrincipalClaims) (func() (string, []any), error) {
	subject := request.GetSession().GetSubject()
	tableID, userID, ok := parseUserTableSubject(subject)
	client, managed := request.GetClient().(*clients.Client)
	session, sessionOK := request.GetSession().(*fosite.DefaultSession)
	if !ok || !managed || !sessionOK || client.UserTableID != tableID || client.Generation == "" {
		return nil, ErrResourceAuthorization
	}
	sid, _ := session.Extra[oidcSessionIDExtra].(string)
	if !validOIDCSessionID(sid) {
		return nil, ErrResourceAuthorization
	}
	var principal PrincipalClaims
	if cachedPrincipal != nil {
		principal = *cachedPrincipal
	} else {
		var err error
		principal, err = s.currentPrincipal(ctx, subject)
		if err != nil {
			return nil, err
		}
	}
	return func() (string, []any) {
		now := s.store.now().UTC().UnixMilli()
		sourceSQL, sourceArgs := userTableSessionGuard(subject, sid, client.ID, now)
		guard := `EXISTS (SELECT 1 FROM oauth_access_tokens at JOIN oauth_token_requests tr ON tr.signature=at.signature
            WHERE at.signature=? AND at.client_id=? AND at.expires_at_unix_ms>?
            AND json_extract(tr.request_json,'$.subject')=? AND json_extract(tr.request_json,'$.extra.goauthy_oidc_session_id')=?
            AND EXISTS(SELECT 1 FROM json_each(at.granted_scopes) WHERE value=?)
            AND EXISTS(SELECT 1 FROM json_each(at.granted_audience) WHERE value=?))
            AND EXISTS(SELECT 1 FROM managed_oauth_clients c WHERE c.id=? AND c.generation=? AND c.revision=? AND c.enabled=1 AND c.deleted=0 AND json_extract(c.metadata_json,'$.user_table_id')=?)
            AND COALESCE((SELECT revision FROM user_table_rbac_principal_versions WHERE table_id=? AND user_id=?),1)=?`
		args := []any{signature, client.ID, now, subject, sid, scope, audience, client.ID, client.Generation, client.Revision, tableID, tableID, userID, principal.Revision}
		return guard + sourceSQL, append(args, sourceArgs...)
	}, nil
}
