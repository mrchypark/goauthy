package oauth

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/loginpolicy"
	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/oauth2"
)

const passwordSnapshotExtra = "goauthy_password_snapshot"
const passwordAuthTimeExtra = "goauthy_password_auth_time"

// Fosite access-denied errors compare equal by field and code alone, and its
// password handler reports every non-ErrNotFound authentication failure as a
// server error. These sentinels keep the two policy denials distinguishable
// through that wrapping so each keeps its own public error.
var (
	errPasswordAdmission     = errors.New("password admission denied")
	errAccountLocked         = errors.New("account locked")
	errPasswordResetRequired = errors.New("password reset required")
)

type passwordAuthenticationKey struct{}
type passwordWriteDeadlineKey struct{}
type passwordClientTableKey struct{}
type passwordTableAuthKey struct{}

type passwordGrantHandler struct {
	*oauth2.ResourceOwnerPasswordCredentialsGrantHandler
	*Store
	users             *identity.Store
	tableAuthenticate func(context.Context, string, string, string) (UserTablePasswordAuthentication, error)
	server            *Server
	locks             *loginpolicy.Store
	onPasswordExpired func(context.Context, string) error
}

func newPasswordGrantHandler(store *Store, users *identity.Store, strategy oauth2.CoreStrategy, config *fosite.Config) *passwordGrantHandler {
	h := &passwordGrantHandler{Store: store, users: users, locks: loginpolicy.NewStore(store.db)}
	h.ResourceOwnerPasswordCredentialsGrantHandler = &oauth2.ResourceOwnerPasswordCredentialsGrantHandler{
		HandleHelper: &oauth2.HandleHelper{AccessTokenStrategy: strategy, AccessTokenStorage: store, Config: config},
		ResourceOwnerPasswordCredentialsGrantStorage: h, RefreshTokenStrategy: strategy, Config: config,
	}
	return h
}

func (h *passwordGrantHandler) Authenticate(ctx context.Context, username, password string) (string, error) {
	snapshot, ok := ctx.Value(passwordAuthenticationKey{}).(*identity.Authentication)
	if !ok {
		return "", fosite.ErrServerError
	}
	if h.users == nil || h.locks == nil {
		return "", fosite.ErrServerError
	}
	peer := browser.PeerIPFromContext(ctx)
	if peer == "" {
		return "", fosite.ErrServerError
	}
	started := time.Now()
	now := h.now().UTC()
	tableID, _ := ctx.Value(passwordClientTableKey{}).(string)
	accountID := username
	if tableID != "" && tableID != AdminUserTableID {
		accountID = tablePasswordAccountID(tableID, username)
	}
	if err := h.checkLockdown(ctx, accountID); err != nil {
		return "", err
	}
	status, err := h.locks.Check(ctx, peer, now)
	if err != nil {
		return "", fosite.ErrServerError
	}
	if !status.BlockedUntil.IsZero() {
		return "", fosite.ErrAccessDenied.WithWrap(errPasswordAdmission)
	}
	allowed, err := h.locks.Allow(ctx, peer, now)
	if err != nil {
		return "", fosite.ErrServerError
	}
	if !allowed {
		return "", fosite.ErrAccessDenied.WithWrap(errPasswordAdmission)
	}
	// The browser path refuses an actively locked account before checking
	// credentials; this grant must not be a way around that lock (GA-OAUTH-006).
	locked, _, err := h.locks.CheckAccountLock(ctx, loginpolicy.AccountStuffingDigest(accountID), h.now().UTC())
	if err != nil {
		return "", fosite.ErrServerError
	}
	if locked {
		return "", fosite.ErrAccessDenied.WithHint("Account locked.").WithWrap(errAccountLocked)
	}
	if tableID != "" && tableID != AdminUserTableID {
		if h.tableAuthenticate == nil {
			return "", fosite.ErrNotFound
		}
		auth, tableErr := h.tableAuthenticate(ctx, tableID, username, password)
		if tableErr != nil || auth.UserID == "" || !validOIDCSessionID(auth.SessionDigest) {
			status, failureErr := h.locks.Failure(ctx, peer, h.now().UTC())
			if failureErr != nil {
				return "", fosite.ErrServerError
			}
			if _, _, failureErr = h.locks.RecordAccountFailure(ctx, loginpolicy.AccountStuffingDigest(accountID), peer, h.now().UTC()); failureErr != nil {
				return "", fosite.ErrServerError
			}
			delay := loginpolicy.Delay(status, time.Since(started))
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-timer.C:
			}
			return "", fosite.ErrNotFound
		}
		if err := h.locks.Success(ctx, peer, time.Since(started)); err != nil {
			return "", fosite.ErrServerError
		}
		*ctx.Value(passwordTableAuthKey{}).(*UserTablePasswordAuthentication) = auth
		return UserTableSubject(tableID, auth.UserID), nil
	}
	auth, err := h.users.AuthenticatePasswordGrant(ctx, username, []byte(password), h.onPasswordExpired)
	if errors.Is(err, identity.ErrPasswordExpired) {
		if auth.Subject == "" {
			return "", fosite.ErrServerError
		}
		return "", fosite.ErrAccessDenied.WithHint("Password reset required.").WithWrap(errPasswordResetRequired)
	}
	if errors.Is(err, identity.ErrInvalidCredentials) {
		status, failureErr := h.locks.Failure(ctx, peer, h.now().UTC())
		if failureErr != nil {
			return "", fosite.ErrServerError
		}
		if _, _, failureErr := h.locks.RecordAccountFailure(ctx, loginpolicy.AccountStuffingDigest(username), peer, h.now().UTC()); failureErr != nil {
			return "", fosite.ErrServerError
		}
		delay := loginpolicy.Delay(status, time.Since(started))
		if setDeadline, ok := ctx.Value(passwordWriteDeadlineKey{}).(func(time.Time) error); ok && delay > 0 {
			if err := setDeadline(time.Now().Add(delay + 5*time.Second)); err != nil {
				return "", fosite.ErrServerError
			}
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-timer.C:
		}
		return "", fosite.ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if err := h.locks.Success(ctx, peer, time.Since(started)); err != nil {
		return "", fosite.ErrServerError
	}
	*snapshot = auth
	return auth.Subject, nil
}

func (h *passwordGrantHandler) HandleTokenEndpointRequest(ctx context.Context, request fosite.AccessRequester) error {
	if !h.CanHandleTokenEndpointRequest(ctx, request) {
		return fosite.ErrUnknownRequest
	}
	if !request.GetClient().GetGrantTypes().Has("password") {
		return fosite.ErrUnauthorizedClient
	}
	// Admission refuses force_mfa together with the password grant; this keeps
	// rows written before that rule from issuing password-only tokens.
	if h.forceMFA(request.GetClient()) {
		return fosite.ErrUnauthorizedClient
	}
	form := request.GetRequestForm()
	if _, ok := exactlyOne(form, "username"); !ok {
		return fosite.ErrInvalidRequest
	}
	if _, ok := exactlyOne(form, "password"); !ok {
		return fosite.ErrInvalidRequest
	}
	var scopes []string
	if client, ok := request.GetClient().(*clients.Client); ok {
		scopes = client.DefaultScopes
	} else {
		var err error
		scopes, err = h.dynamicClients.DefaultScopes(ctx, request.GetClient().GetID())
		if err != nil {
			return fosite.ErrServerError
		}
	}
	// The pinned password producer selects defaults and ignores resource.
	request.SetRequestedScopes(append(fosite.Arguments(nil), scopes...))
	form.Set("scope", strings.Join(scopes, " "))
	delete(form, "resource")
	request.SetRequestedAudience(nil)
	snapshot := identity.Authentication{}
	ctx = context.WithValue(ctx, passwordAuthenticationKey{}, &snapshot)
	tableAuth := UserTablePasswordAuthentication{}
	ctx = context.WithValue(ctx, passwordTableAuthKey{}, &tableAuth)
	ctx = context.WithValue(ctx, passwordClientTableKey{}, clientUserTable(request.GetClient()))
	if err := h.ResourceOwnerPasswordCredentialsGrantHandler.HandleTokenEndpointRequest(ctx, request); err != nil {
		// Restore the policy denials the grant handler collapsed into a server
		// error; a storage failure keeps that server error.
		if errors.Is(err, errPasswordAdmission) {
			return fosite.ErrAccessDenied
		}
		if errors.Is(err, errAccountLocked) {
			return fosite.ErrAccessDenied.WithHint("Account locked.")
		}
		if errors.Is(err, errPasswordResetRequired) {
			return fosite.ErrAccessDenied.WithHint("Password reset required.")
		}
		return err
	}
	session, ok := request.GetSession().(*fosite.DefaultSession)
	if !ok {
		return fosite.ErrServerError
	}
	tableID := clientUserTable(request.GetClient())
	if tableID == AdminUserTableID && (snapshot.Subject == "" || snapshot.PasswordGeneration < 1 || snapshot.AuthenticationGeneration < 1) {
		return fosite.ErrServerError
	}
	if tableID != AdminUserTableID && (tableAuth.UserID == "" || !validOIDCSessionID(tableAuth.SessionDigest)) {
		return fosite.ErrInvalidGrant
	}
	if session.Extra == nil {
		session.Extra = map[string]interface{}{}
	}
	if tableID == AdminUserTableID {
		session.Extra[passwordSnapshotExtra] = snapshot
	} else {
		if h.server == nil {
			return fosite.ErrServerError
		}
		sid, err := h.server.createUserTableOIDCSessionFromSource(ctx, request.GetClient(), session.Subject, tableID, tableAuth.UserID, tableAuth.SessionDigest, "password")
		if err != nil {
			return fosite.ErrInvalidGrant
		}
		assurance, err := h.server.userTableSessionAssurance(ctx, session.Subject, sid, request.GetClient().GetID())
		if err != nil {
			return fosite.ErrInvalidGrant
		}
		session.Extra[oidcSessionIDExtra] = sid
		session.Extra[oidcAuthMethodExtra] = assurance.Method
		session.Extra[passwordAuthTimeExtra] = strconv.FormatInt(assurance.AuthTime.Unix(), 10)
	}
	if tableID == AdminUserTableID {
		session.Extra[passwordAuthTimeExtra] = strconv.FormatInt(time.Now().UTC().Unix(), 10)
	}
	for _, scope := range scopes {
		request.GrantScope(scope)
	}
	return nil
}

func (h *passwordGrantHandler) PopulateTokenEndpointResponse(ctx context.Context, request fosite.AccessRequester, response fosite.AccessResponder) error {
	if !h.CanHandleTokenEndpointRequest(ctx, request) {
		return fosite.ErrUnknownRequest
	}
	session, ok := request.GetSession().(*fosite.DefaultSession)
	if !ok {
		return fosite.ErrServerError
	}
	var err error
	if isUserTableSubject(session.Subject) {
		sid, _ := session.Extra[oidcSessionIDExtra].(string)
		ctx, err = h.bindUserTableIssuance(ctx, session.Subject, sid, request.GetClient().GetID())
		if err == nil {
			tableID, _, _ := parseUserTableSubject(session.Subject)
			ctx, err = h.beginUserTablePasswordTX(ctx, session.Subject, loginpolicy.AccountStuffingDigest(tablePasswordAccountID(tableID, request.GetRequestForm().Get("username"))))
		}
	} else {
		snapshot, ok := session.Extra[passwordSnapshotExtra].(identity.Authentication)
		if !ok || snapshot.Subject != session.Subject {
			return fosite.ErrInvalidGrant
		}
		if err := h.checkLockdown(ctx, request.GetRequestForm().Get("username")); err != nil {
			return err
		}
		delete(session.Extra, passwordSnapshotExtra)
		if err := h.users.RecordPasswordLogin(ctx, snapshot); err != nil {
			return err
		}
		accountHash := loginpolicy.AccountStuffingDigest(request.GetRequestForm().Get("username"))
		ctx, err = h.beginPasswordTX(ctx, snapshot.Subject, snapshot.PasswordGeneration, snapshot.AuthenticationGeneration, accountHash)
	}
	if err != nil {
		return err
	}
	defer h.Rollback(ctx)
	lifetime := fosite.GetEffectiveLifespan(request.GetClient(), fosite.GrantTypePassword, fosite.AccessToken, h.Config.GetAccessTokenLifespan(ctx))
	accessSignature, err := h.IssueAccessToken(ctx, lifetime, request, response)
	if err != nil {
		return err
	}
	// Select refresh issuance by enabled flow, not offline_access.
	if request.GetClient().GetGrantTypes().Has("refresh_token") {
		refresh, signature, err := h.RefreshTokenStrategy.GenerateRefreshToken(ctx, request)
		if err != nil {
			return err
		}
		if err := h.CreateRefreshTokenSession(ctx, signature, accessSignature, request.Sanitize(nil)); err != nil {
			return err
		}
		response.SetExtra("refresh_token", refresh)
	}
	return h.Commit(ctx)
}

func tablePasswordAccountID(tableID, username string) string {
	return tableID + "\x00" + strings.ToLower(strings.TrimSpace(username))
}

func (h *passwordGrantHandler) checkLockdown(ctx context.Context, username string) error {
	lockdown := loginpolicy.NewLockdownStore(h.Store.db)
	locked, _, _, err := lockdown.IsLockedDown(ctx)
	if err != nil {
		return fosite.ErrServerError
	}
	if locked {
		admin, err := lockdown.IsAdminByUsername(ctx, username)
		if err != nil {
			return fosite.ErrServerError
		}
		if !admin {
			return fosite.ErrAccessDenied.WithWrap(errPasswordAdmission)
		}
	}
	return nil
}
