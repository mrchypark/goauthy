package oauth

import (
	"context"
	"mime"
	"net/http"
	"sync"

	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/ory/fosite"
)

const oauthFormLimit = 16 << 10

func formRequest(w http.ResponseWriter, r *http.Request) error {
	if len(r.Header.Values("Authorization")) > 1 {
		return fosite.ErrInvalidRequest.WithHint("Authorization must not be repeated.")
	}
	contentTypes := r.Header.Values("Content-Type")
	if len(contentTypes) != 1 {
		return fosite.ErrInvalidRequest.WithHint("Content-Type must be application/x-www-form-urlencoded.")
	}
	if mediaType, _, err := mime.ParseMediaType(contentTypes[0]); err != nil || mediaType != "application/x-www-form-urlencoded" {
		return fosite.ErrInvalidRequest.WithHint("Content-Type must be application/x-www-form-urlencoded.")
	}
	r.Body = http.MaxBytesReader(w, r.Body, oauthFormLimit)
	return nil
}

// IntrospectionHandler serves RFC 7662 to authenticated registered clients.
// Caller authentication does not currently impose an audience-specific ACL.
func (s *Server) IntrospectionHandler() http.Handler {
	return s.introspectionHandler(true)
}

// The false path keeps the pre-cache behavior available to the package benchmark.
func (s *Server) introspectionHandler(reuseVerification bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := formRequest(w, r); err != nil {
			s.provider.WriteIntrospectionError(r.Context(), w, err)
			return
		}
		if _, _, ok := r.BasicAuth(); !ok {
			s.provider.WriteIntrospectionError(r.Context(), w, fosite.ErrRequestUnauthorized.WithHint("HTTP Basic authentication is required."))
			return
		}
		if reuseVerification {
			r = r.WithContext(withAccessTokenVerificationCache(r.Context()))
		}
		response, err := s.provider.NewIntrospectionRequest(r.Context(), r, &fosite.DefaultSession{})
		if err != nil {
			if oauthBackendUnavailable(err) {
				writeOAuthServiceUnavailable(w)
				return
			}
			s.provider.WriteIntrospectionError(r.Context(), w, err)
			return
		}
		var (
			principalValid bool
			principalErr   error
			accountErr     error
			claims         PrincipalClaims
			custom         customClaimsSnapshot
			needsApply     bool
		)
		if response.IsActive() {
			if s.isRefreshableIntrospectionSession(response) {
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					claims, custom, principalValid, principalErr = s.loadIntrospectionPrincipal(r.Context(), response)
					needsApply = true
				}()
				go func() {
					defer wg.Done()
					accountErr = s.store.validateTokenAccounts(r.Context(), response.GetAccessRequester())
				}()
				wg.Wait()
				if needsApply && principalErr == nil && principalValid {
					principalValid = applyIntrospectionPrincipal(response.GetAccessRequester(), claims, custom)
				}
			} else {
				principalValid = true
				accountErr = s.store.validateTokenAccounts(r.Context(), response.GetAccessRequester())
			}
		} else {
			principalValid = true
		}
		if oauthBackendUnavailable(principalErr) {
			writeOAuthServiceUnavailable(w)
			return
		}
		if oauthBackendUnavailable(accountErr) {
			writeOAuthServiceUnavailable(w)
			return
		}
		if !principalValid || accountErr != nil {
			// RFC 7662 requires a valid caller to receive an inactive response
			// when the subject is no longer eligible. Do not expose persisted
			// session Extra claims in that case.
			response = &fosite.IntrospectionResponse{}
		}
		if request := response.GetAccessRequester(); request != nil {
			if session, ok := request.GetSession().(*fosite.DefaultSession); ok {
				audiences, audienceErr := accessResourceAudiences(request)
				subject, machine, err := machineTokenSubject(request)
				// Check the stored issuance evidence, never the caller's token_type_hint.
				client, managed := request.GetClient().(*clients.Client)
				invalidServiceToken := managed && client.ServiceAccount && (!machine ||
					response.GetTokenUse() != fosite.AccessToken ||
					request.GetRequestForm().Get("grant_type") != "client_credentials")
				if err != nil || audienceErr != nil || invalidServiceToken {
					response = &fosite.IntrospectionResponse{}
				} else {
					session.Subject = subject
					for _, audience := range audiences {
						request.GrantAudience(audience)
					}
				}
				delete(session.Extra, accessDefaultAudiencesExtra)
				delete(session.Extra, machineSubjectExtra)
				delete(session.Extra, actorMachineExtra)
				delete(session.Extra, "goauthy_custom_root")
				delete(session.Extra, clientCredentialsClaimsExtra)
				delete(session.Extra, clientCredentialsClaimsAtRootExtra)
				delete(session.Extra, deviceOIDCExtra)
				delete(session.Extra, passwordAuthTimeExtra)
				delete(session.Extra, exchangeParentSourceExtra)
				delete(session.Extra, exchangeParentActorExtra)
			}
		}
		s.provider.WriteIntrospectionResponse(r.Context(), w, response)
	})
}

func (s *Server) isRefreshableIntrospectionSession(response fosite.IntrospectionResponder) bool {
	if !response.IsActive() || s.oidc == nil {
		return false
	}
	request := response.GetAccessRequester()
	if request == nil {
		return false
	}
	session, ok := request.GetSession().(*fosite.DefaultSession)
	if !ok {
		return false
	}
	deviceOrigin, _ := session.Extra[deviceOIDCExtra].(bool)
	_, passwordOrigin := session.Extra[passwordAuthTimeExtra]
	return !session.GetExpiresAt(fosite.AuthorizeCode).IsZero() || deviceOrigin || passwordOrigin
}

// loadIntrospectionPrincipal reads current principal and custom claims without
// mutating session.Extra, so callers can run it concurrently with read-only
// validation checks before calling applyIntrospectionPrincipal.
func (s *Server) loadIntrospectionPrincipal(ctx context.Context, response fosite.IntrospectionResponder) (PrincipalClaims, customClaimsSnapshot, bool, error) {
	if !s.isRefreshableIntrospectionSession(response) {
		return PrincipalClaims{}, customClaimsSnapshot{}, true, nil
	}
	request := response.GetAccessRequester()
	session := request.GetSession().(*fosite.DefaultSession)
	if session.Subject == "" {
		return PrincipalClaims{}, customClaimsSnapshot{}, false, nil
	}
	var (
		subjectErr error
		claims     PrincipalClaims
		claimsErr  error
		custom     customClaimsSnapshot
		customErr  error
		wg         sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		claims, claimsErr = s.currentPrincipal(ctx, session.Subject)
	}()
	go func() {
		defer wg.Done()
		custom, customErr = s.currentCustomClaims(ctx, session.Subject, request.GetGrantedScopes())
	}()
	if s.oidc.ValidateSubject != nil || isUserTableSubject(session.Subject) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			subjectErr = s.validateSubject(ctx, session.Subject)
		}()
	}
	wg.Wait()
	for _, err := range []error{subjectErr, claimsErr, customErr} {
		if err != nil {
			if oauthBackendUnavailable(err) {
				return PrincipalClaims{}, customClaimsSnapshot{}, false, err
			}
			return PrincipalClaims{}, customClaimsSnapshot{}, false, nil
		}
	}
	if !request.GetGrantedScopes().Has(groupsScope) {
		claims.Groups = nil
	}
	return claims, custom, true, nil
}

func applyIntrospectionPrincipal(request fosite.AccessRequester, claims PrincipalClaims, custom customClaimsSnapshot) bool {
	return setPrincipalClaims(request, claims) == nil && setCustomAccessClaims(request, custom.access) == nil
}

// refreshIntrospectionPrincipal makes persisted OAuth claims non-authoritative
// for end-user access tokens. Other grants deliberately retain their existing
// introspection behavior and never receive these claims here.
func (s *Server) refreshIntrospectionPrincipal(ctx context.Context, response fosite.IntrospectionResponder) (bool, error) {
	claims, custom, ok, err := s.loadIntrospectionPrincipal(ctx, response)
	if err != nil || !ok {
		return ok, err
	}
	if !s.isRefreshableIntrospectionSession(response) {
		return true, nil
	}
	return applyIntrospectionPrincipal(response.GetAccessRequester(), claims, custom), nil
}

// RevocationHandler serves RFC 7009 to authenticated registered clients.
func (s *Server) RevocationHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := formRequest(w, r); err != nil {
			s.provider.WriteRevocationResponse(r.Context(), w, err)
			return
		}
		if _, _, ok := r.BasicAuth(); !ok {
			s.provider.WriteRevocationResponse(r.Context(), w, fosite.ErrInvalidClient)
			return
		}
		s.provider.WriteRevocationResponse(r.Context(), w, s.provider.NewRevocationRequest(r.Context(), r))
	})
}
