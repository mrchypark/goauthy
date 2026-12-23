package oauth

import (
	"context"
	"io"
	"net/http"
	"sync"

	"github.com/ory/fosite"
)

// ForwardAuthHandler verifies a browser access token for a reverse proxy and,
// when explicitly enabled, emits a current identity projection.
func (s *Server) ForwardAuthHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clearForwardAuthHeaders(r.Header)
		clearForwardAuthHeaders(w.Header())
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.URL.RawQuery != "" || !emptyForwardAuthBody(r) {
			writeForwardAuthUnauthorized(w)
			if s.metrics != nil {
				s.metrics.TokenReject()
			}
			return
		}
		scheme, token, ok := authorizationToken(r)
		if !ok || !sameAuthorizationScheme(scheme, "Bearer") || s.oidc == nil {
			writeForwardAuthUnauthorized(w)
			if s.metrics != nil {
				s.metrics.TokenReject()
			}
			return
		}
		signature := s.accessTokens.AccessTokenSignature(r.Context(), token)
		request, err := s.store.GetAccessTokenSession(r.Context(), signature, nil)
		if err != nil {
			if oauthBackendUnavailable(err) {
				writeOAuthServiceUnavailable(w)
				if s.metrics != nil {
					s.metrics.TokenReject()
				}
				return
			}
			writeForwardAuthUnauthorized(w)
			if s.metrics != nil {
				s.metrics.TokenReject()
			}
			return
		}
		if s.accessTokens.ValidateAccessToken(r.Context(), request, token) != nil || !request.GetGrantedScopes().Has(openidScope) || request.GetSession().GetSubject() == "" || sessionDPoPJKT(request.GetSession()) != "" {
			writeForwardAuthUnauthorized(w)
			if s.metrics != nil {
				s.metrics.TokenReject()
			}
			return
		}
		ctx := context.WithValue(r.Context(), managedClientSnapshotsKey{}, make(map[string]fosite.Client))
		r = r.WithContext(ctx)
		clientID := request.GetClient().GetID()
		subject := request.GetSession().GetSubject()
		var (
			clientErr  error
			subjectErr error
			policy     ClientGroupPolicy
			policySet  bool
			policyErr  error
			principal  PrincipalClaims
			prinErr    error
			profile    ForwardAuthProfile
			profileErr error
			passkey    bool
			passkeyErr error
			accountErr error
			wg         sync.WaitGroup
		)
		skipValidateSubject := s.oidc.ForwardAuthEnabled && isUserTableSubject(subject)
		missingForwardResolvers := s.oidc.ForwardAuthEnabled && !isUserTableSubject(subject) &&
			(s.oidc.ResolvePrincipal == nil || s.oidc.ResolveForwardAuthProfile == nil || s.oidc.ResolveForwardAuthPasskeyEnrollment == nil)
		wg.Add(3)
		go func() {
			defer wg.Done()
			_, clientErr = s.store.GetClient(r.Context(), clientID)
		}()
		go func() {
			defer wg.Done()
			policy, policySet, policyErr = s.clientGroupPolicy(r.Context(), clientID)
		}()
		go func() {
			defer wg.Done()
			principal, prinErr = s.currentPrincipal(r.Context(), subject)
		}()
		if !skipValidateSubject {
			wg.Add(1)
			go func() {
				defer wg.Done()
				subjectErr = s.validateSubject(r.Context(), subject)
			}()
		}
		if s.oidc.ForwardAuthEnabled && !missingForwardResolvers {
			wg.Add(2)
			go func() {
				defer wg.Done()
				profile, profileErr = s.resolveForwardAuthProfile(r.Context(), subject)
			}()
			go func() {
				defer wg.Done()
				passkey, passkeyErr = s.resolveForwardAuthPasskeyEnrollment(r.Context(), subject)
			}()
		}
		wg.Wait()
		if clientErr != nil {
			if oauthBackendUnavailable(clientErr) {
				writeOAuthServiceUnavailable(w)
				if s.metrics != nil {
					s.metrics.TokenReject()
				}
				return
			}
			writeForwardAuthUnauthorized(w)
			if s.metrics != nil {
				s.metrics.TokenReject()
			}
			return
		}
		if subjectErr != nil {
			if oauthBackendUnavailable(subjectErr) {
				writeOAuthServiceUnavailable(w)
				if s.metrics != nil {
					s.metrics.TokenReject()
				}
				return
			}
			writeForwardAuthUnauthorized(w)
			if s.metrics != nil {
				s.metrics.TokenReject()
			}
			return
		}
		if policyErr != nil {
			if oauthBackendUnavailable(policyErr) {
				writeOAuthServiceUnavailable(w)
				if s.metrics != nil {
					s.metrics.TokenReject()
				}
				return
			}
			writeForwardAuthUnauthorized(w)
			if s.metrics != nil {
				s.metrics.TokenReject()
			}
			return
		}
		if (policySet || s.oidc.ForwardAuthEnabled) && prinErr != nil {
			if oauthBackendUnavailable(prinErr) {
				writeOAuthServiceUnavailable(w)
				if s.metrics != nil {
					s.metrics.TokenReject()
				}
				return
			}
			writeForwardAuthUnauthorized(w)
			if s.metrics != nil {
				s.metrics.TokenReject()
			}
			return
		}
		if policySet && enforceClientGroupPolicy(principal, policy) != nil {
			writeForwardAuthUnauthorized(w)
			if s.metrics != nil {
				s.metrics.TokenReject()
			}
			return
		}
		if s.oidc.ForwardAuthEnabled {
			if missingForwardResolvers {
				writeForwardAuthUnauthorized(w)
				if s.metrics != nil {
					s.metrics.TokenReject()
				}
				return
			}
			if profileErr != nil || passkeyErr != nil {
				if oauthBackendUnavailable(profileErr) || oauthBackendUnavailable(passkeyErr) {
					writeOAuthServiceUnavailable(w)
					if s.metrics != nil {
						s.metrics.TokenReject()
					}
					return
				}
				writeForwardAuthUnauthorized(w)
				if s.metrics != nil {
					s.metrics.TokenReject()
				}
				return
			}
			identity := ForwardAuthIdentity{
				Subject: subject, Roles: principal.Roles, Groups: principal.Groups,
				Email: profile.Email, EmailVerified: profile.EmailVerified, FamilyName: profile.FamilyName,
				GivenName: profile.GivenName, PreferredUsername: profile.PreferredUsername, MFAEnabled: passkey,
			}
			if err := ApplyForwardAuthHeaders(w.Header(), identity, true); err != nil {
				writeForwardAuthUnauthorized(w)
				if s.metrics != nil {
					s.metrics.TokenReject()
				}
				return
			}
		}
		accountErr = s.store.validateTokenAccounts(r.Context(), request)
		if accountErr != nil {
			clearForwardAuthHeaders(w.Header())
			if oauthBackendUnavailable(accountErr) {
				writeOAuthServiceUnavailable(w)
				if s.metrics != nil {
					s.metrics.TokenReject()
				}
				return
			}
			writeForwardAuthUnauthorized(w)
			if s.metrics != nil {
				s.metrics.TokenReject()
			}
			return
		}
		if s.metrics != nil {
			s.metrics.TokenOK()
		}
		w.WriteHeader(http.StatusOK)
	})
}

func emptyForwardAuthBody(r *http.Request) bool {
	if r.ContentLength > 0 {
		return false
	}
	if r.Body == nil {
		return true
	}
	var byte [1]byte
	n, err := r.Body.Read(byte[:])
	return n == 0 && err == io.EOF
}

func writeForwardAuthUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	w.WriteHeader(http.StatusUnauthorized)
}
