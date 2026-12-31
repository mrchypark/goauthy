package oauth

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sync"

	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/ory/fosite"
)

// UserInfoHandler serves the minimal OpenID Connect UserInfo response.
func (s *Server) UserInfoHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if len(r.URL.RawQuery) > oauthFormLimit || r.URL.Query().Has("access_token") || !validUserInfoBody(w, r) {
			writeUserInfoUnauthorized(w)
			return
		}
		_, token, ok := authorizationToken(r)
		if !ok || s.oidc == nil {
			writeUserInfoUnauthorized(w)
			return
		}
		signature := s.accessTokens.AccessTokenSignature(r.Context(), token)
		request, err := s.store.GetAccessTokenSession(r.Context(), signature, &fosite.DefaultSession{})
		if err != nil {
			if oauthBackendUnavailable(err) {
				writeOAuthServiceUnavailable(w)
				return
			}
			writeUserInfoUnauthorized(w)
			return
		}
		if s.accessTokens.ValidateAccessToken(r.Context(), request, token) != nil || !request.GetGrantedScopes().Has(openidScope) || request.GetSession().GetSubject() == "" {
			if sessionDPoPJKT(request.GetSession()) != "" {
				writeUserInfoDPoPUnauthorized(w)
			} else {
				writeUserInfoUnauthorized(w)
			}
			return
		}
		if err := s.verifyDPoPResourceRequest(r.Context(), r, request, token); err != nil {
			if oauthBackendUnavailable(err) {
				writeOAuthServiceUnavailable(w)
				return
			}
			var nonceErr *dpopNonceError
			if errors.As(err, &nonceErr) {
				w.Header().Set("DPoP-Nonce", nonceErr.nonce)
				w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if sessionDPoPJKT(request.GetSession()) != "" {
				writeUserInfoDPoPUnauthorized(w)
				return
			}
			writeUserInfoUnauthorized(w)
			return
		}
		subject := request.GetSession().GetSubject()
		scopes := request.GetGrantedScopes()
		wantProfile := scopes.HasOneOf("profile", "email", "address", "phone")
		var (
			clientErr      error
			subjectErr     error
			claims         PrincipalClaims
			claimsErr      error
			custom         customClaimsSnapshot
			customErr      error
			profile        oidc.ProfileClaims
			profileErr     error
			accountErr     error
			wg             sync.WaitGroup
		)
		wg.Add(5)
		go func() {
			defer wg.Done()
			if _, ok := request.GetClient().(*ephemeralClient); ok {
				if s.store.cimd == nil {
					clientErr = fosite.ErrNotFound
				}
				return
			}
			_, clientErr = s.store.GetClient(r.Context(), request.GetClient().GetID())
		}()
		go func() {
			defer wg.Done()
			subjectErr = s.validateSubject(r.Context(), subject)
		}()
		go func() {
			defer wg.Done()
			claims, claimsErr = s.currentPrincipal(r.Context(), subject)
		}()
		go func() {
			defer wg.Done()
			custom, customErr = s.currentCustomClaims(r.Context(), subject, scopes)
		}()
		go func() {
			defer wg.Done()
			accountErr = s.store.validateTokenAccounts(r.Context(), request)
		}()
		if wantProfile {
			wg.Add(1)
			go func() {
				defer wg.Done()
				profile, profileErr = s.resolveProfile(r.Context(), subject)
			}()
		}
		wg.Wait()
		for _, err := range []error{clientErr, subjectErr, claimsErr, customErr, profileErr} {
			if err != nil {
				if oauthBackendUnavailable(err) {
					writeOAuthServiceUnavailable(w)
					return
				}
				writeUserInfoUnauthorized(w)
				return
			}
		}
		response := map[string]any{"sub": subject, "roles": claims.Roles}
		if scopes.Has(groupsScope) {
			response["groups"] = claims.Groups
		}
		if wantProfile {
			profile = scopedProfile(profile, scopes)
			addProfileClaims(response, profile)
		}
		if err := addCustomClaims(response, custom.access); err != nil {
			writeUserInfoUnauthorized(w)
			return
		}
		if accountErr != nil {
			if oauthBackendUnavailable(accountErr) {
				writeOAuthServiceUnavailable(w)
				return
			}
			writeUserInfoUnauthorized(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	})
}

func addProfileClaims(response map[string]any, profile oidc.ProfileClaims) {
	if profile.Email != nil {
		response["email"] = *profile.Email
	}
	if profile.EmailVerified != nil {
		response["email_verified"] = *profile.EmailVerified
	}
	if profile.Name != nil {
		response["name"] = *profile.Name
	}
	if profile.PreferredUsername != nil {
		response["preferred_username"] = *profile.PreferredUsername
	}
	if profile.GivenName != nil {
		response["given_name"] = *profile.GivenName
	}
	if profile.FamilyName != nil {
		response["family_name"] = *profile.FamilyName
	}
	if profile.Birthdate != nil {
		response["birthdate"] = *profile.Birthdate
	}
	if len(profile.Address) != 0 {
		response["address"] = profile.Address
	}
	if profile.PhoneNumber != nil {
		response["phone_number"] = *profile.PhoneNumber
	}
	if profile.PhoneNumberVerified != nil {
		response["phone_number_verified"] = *profile.PhoneNumberVerified
	}
	if profile.Zoneinfo != nil {
		response["zoneinfo"] = *profile.Zoneinfo
	}
	if profile.Locale != nil {
		response["locale"] = *profile.Locale
	}
}

func validUserInfoBody(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		return true
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, oauthFormLimit))
	if err != nil {
		return false
	}
	if len(body) == 0 {
		return true
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return false
	}
	values, err := url.ParseQuery(string(body))
	return err == nil && len(values) == 0
}

func writeUserInfoUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	w.WriteHeader(http.StatusUnauthorized)
}

func writeUserInfoDPoPUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "DPoP")
	w.WriteHeader(http.StatusUnauthorized)
}
