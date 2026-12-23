package login

import (
	"errors"
	"html/template"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/i18n"
	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/ui"
)

var profilePage = template.Must(template.Must(ui.NewTemplates("profile")).Parse(`<!doctype html><html lang="{{.Language}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">{{template "goauthy-head" .IssuerPath}}{{if .Brand.FaviconURL}}<link rel="icon" href="{{.Brand.FaviconURL}}">{{end}}<link rel="stylesheet" href="{{.IssuerPath}}/auth/v1/theme/global.css">{{if .ThemeURL}}<link rel="stylesheet" href="{{.ThemeURL}}">{{end}}<title>{{if eq .Language "ko"}}{{.Brand.ScreenText .Language "profile" "title" "프로필 업데이트"}}{{else}}{{.Brand.ScreenText .Language "profile" "title" "Update Profile"}}{{end}}</title></head><body class="auth-page"><header class="auth-brand">{{template "goauthy-brand" (dict "Base" "" "LogoURL" .Brand.LogoURL "LogoDarkURL" .Brand.LogoDarkURL "Name" .Brand.Name)}}</header><main class="auth-panel"><p class="auth-eyebrow">{{if eq .Language "ko"}}{{.Brand.ScreenText .Language "profile" "eyebrow" "내 계정"}}{{else}}{{.Brand.ScreenText .Language "profile" "eyebrow" "YOUR ACCOUNT"}}{{end}}</p><h1>{{if eq .Language "ko"}}{{.Brand.ScreenText .Language "profile" "title" "프로필 업데이트"}}{{else}}{{.Brand.ScreenText .Language "profile" "title" "Update Profile"}}{{end}}</h1>{{if .Error}}<p class="auth-error" role="alert">{{.Error}}</p>{{end}}<form method="post" action=""><input type="hidden" name="interaction" value="{{.Interaction}}"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}">{{range .Fields}}{{if .Hidden}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">{{else}}<label>{{.Label}} {{template "input" (dict "Name" .Name "Value" .Value "Readonly" .Readonly "Required" .Required)}}</label>{{end}}{{end}}{{ $buttonLabel := "" }}{{if eq .Language "ko"}}{{$buttonLabel = .Brand.ScreenText .Language "profile" "button" "저장"}}{{else}}{{$buttonLabel = .Brand.ScreenText .Language "profile" "button" "Save"}}{{end}}{{template "button" (dict "Label" $buttonLabel "Type" "submit")}}</form><p><a id="profile-account-link" href="{{.Account}}">{{if eq .Language "ko"}}계정으로 나가기{{else}}Exit to account{{end}}</a></p></main></body></html>`))

type profileField struct {
	Name     string
	Label    string
	Value    string
	Readonly bool
	Required bool
	Hidden   bool
}

type profilePageData struct {
	IssuerPath        string
	Interaction       string
	CSRFToken         string
	ThemeURL          string
	Brand             LoginBranding
	Error             string
	Language, Account string
	Fields            []profileField
}

// SetUserValuesPolicy validates and stores a static profile continuation policy.
// Default is disabled (RevalidateDuringLogin=false).
func (h *Handler) SetUserValuesPolicy(policy identity.UserValuesPolicy) error {
	if err := policy.Validate(); err != nil {
		return err
	}
	h.userValuesPolicy = &policy
	return nil
}

// needsProfileUpdate returns whether the authenticated user needs a profile
// update for the given request, or an error if the check could not be performed.
func (h *Handler) needsProfileUpdate(r *http.Request, subject, clientID string) (bool, error) {
	if h.userValuesPolicy == nil {
		return false, nil
	}
	return h.identity.NeedsProfileUpdate(r.Context(), *h.userValuesPolicy, subject, clientID)
}

// profileIssuerPath returns the path prefix under the issuer for /auth/profile.
func profileIssuerPath(issuer string) string {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" {
		return "/auth/profile"
	}
	base := strings.TrimRight(u.Path, "/")
	return base + "/auth/profile"
}

// createProfileInteraction creates a new browser authorization interaction
// bound to the authenticated raw session token with the validated requestID
// and the original URL payload with 5m expiry, and redirects to the profile page.
func (h *Handler) createProfileInteraction(w http.ResponseWriter, r *http.Request, sessionToken string, requestID string, session browser.Session, originalURL string) {
	h.createProfileInteractionPayload(w, r, sessionToken, requestID, []byte(originalURL))
}

func (h *Handler) createProfileInteractionPayload(w http.ResponseWriter, r *http.Request, sessionToken, requestID string, payload []byte) {
	interaction, err := h.browser.CreateAuthorizationInteraction(r.Context(), sessionToken, requestID, payload, h.now().Add(interactionLifetime))
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	redirectPath := profileIssuerPath(h.issuer) + "?interaction=" + url.QueryEscape(interaction.Token)
	http.Redirect(w, r, redirectPath, http.StatusFound)
}

func (h *Handler) renderProfilePage(w http.ResponseWriter, r *http.Request, status int, redirectURI, clientID, interactionToken, csrf, language, errMsg string, fields []profileField) {
	themeURL, err := h.resolveThemeURL(r.Context(), clientID)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	brand, err := h.resolveBranding(r.Context(), clientID)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	securityHeaders(w)
	localizedHTMLHeaders(w, language)
	w.Header().Set("Content-Security-Policy", authorizationFormCSP(redirectURI))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if status != http.StatusOK {
		w.WriteHeader(status)
	}
	issuerBase := strings.TrimSuffix(profileIssuerPath(h.issuer), "/auth/profile")
	_ = profilePage.Execute(w, profilePageData{
		IssuerPath:  issuerBase,
		Interaction: interactionToken,
		CSRFToken:   csrf,
		ThemeURL:    themeURL,
		Brand:       brand,
		Error:       errMsg,
		Language:    language,
		Account:     issuerBase + "/account",
		Fields:      fields,
	})
}

// profileGET handles GET /auth/profile?interaction=<token>
func (h *Handler) profileGET(w http.ResponseWriter, r *http.Request) {
	session, sessionToken, ok := h.sessionReadOnly(r)
	if !ok || !session.Authenticated() {
		http.Error(w, "Invalid profile request", http.StatusForbidden)
		return
	}
	interactionValues := r.URL.Query()["interaction"]
	if len(interactionValues) != 1 || interactionValues[0] == "" {
		http.Error(w, "Invalid profile request", http.StatusBadRequest)
		return
	}
	interactionToken := interactionValues[0]
	interaction, err := h.browser.LoadAuthorizationInteractionReadOnlyForSession(r.Context(), sessionToken, interactionToken)
	if err != nil {
		http.Error(w, "Invalid profile request", http.StatusForbidden)
		return
	}
	target, err := h.resolveProfileRequest(r, interaction.Payload, session)
	request := target.policy
	if err != nil {
		http.Error(w, "Invalid profile request", http.StatusForbidden)
		return
	}
	if h.userValuesPolicy == nil || !h.userValuesPolicy.RevalidateDuringLogin {
		http.Error(w, "Profile update not enabled", http.StatusServiceUnavailable)
		return
	}
	policy := *h.userValuesPolicy
	if request.ForceMFA && session.AuthenticationMethod != "mfa" {
		http.Error(w, "Invalid profile request", http.StatusForbidden)
		return
	}
	if request.MaxAgeSeconds != nil {
		maxAge := *request.MaxAgeSeconds
		if maxAge > 0 && session.CreatedAt.Add(time.Duration(maxAge)*time.Second).Before(h.now()) {
			http.Error(w, "Invalid profile request", http.StatusForbidden)
			return
		}
	}
	claims, err := h.identity.ProfileClaimsBySubject(r.Context(), session.Subject)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	csrf, err := browser.DeriveCSRFToken(sessionToken)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	language := i18n.UILanguageFromRequest(r)
	fields := buildProfileFields(policy, claims, language)
	h.renderProfilePage(w, r, http.StatusOK, request.RedirectURI, request.ClientID, interactionToken, csrf, language, "", fields)
}

// profilePOST handles POST /auth/profile
func (h *Handler) profilePOST(w http.ResponseWriter, r *http.Request) {
	if !sameIssuerOrigin(r, h.issuer) || crossSite(r.Header.Values("Sec-Fetch-Site")) {
		http.Error(w, "Invalid profile request", http.StatusForbidden)
		return
	}
	session, sessionToken, ok := h.session(r)
	if !ok || !session.Authenticated() {
		http.Error(w, "Invalid profile request", http.StatusForbidden)
		return
	}
	interactionValues := r.URL.Query()["interaction"]
	if len(interactionValues) != 1 || interactionValues[0] == "" {
		http.Error(w, "Invalid profile request", http.StatusBadRequest)
		return
	}
	interactionToken := interactionValues[0]
	if len(r.Header.Values("Content-Type")) != 1 {
		http.Error(w, "Invalid profile request", http.StatusBadRequest)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		http.Error(w, "Invalid profile request", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, formLimit)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid profile request", http.StatusBadRequest)
		return
	}
	csrfValues, csrfOK := r.PostForm["csrf_token"]
	if !csrfOK || len(csrfValues) != 1 || csrfValues[0] == "" {
		http.Error(w, "Invalid profile request", http.StatusBadRequest)
		return
	}
	if err := browser.ValidateCSRFToken(sessionToken, csrfValues[0]); err != nil {
		http.Error(w, "Invalid profile request", http.StatusForbidden)
		return
	}
	interactionValues, interactionOK := r.PostForm["interaction"]
	if !interactionOK || len(interactionValues) != 1 || interactionValues[0] == "" {
		http.Error(w, "Invalid profile request", http.StatusBadRequest)
		return
	}
	if interactionValues[0] != interactionToken {
		http.Error(w, "Invalid profile request", http.StatusBadRequest)
		return
	}
	if h.userValuesPolicy == nil || !h.userValuesPolicy.RevalidateDuringLogin {
		http.Error(w, "Profile update not enabled", http.StatusServiceUnavailable)
		return
	}
	policy := *h.userValuesPolicy
	interaction, err := h.browser.LoadAuthorizationInteractionReadOnlyForSession(r.Context(), sessionToken, interactionToken)
	if err != nil {
		http.Error(w, "Invalid profile request", http.StatusForbidden)
		return
	}
	target, err := h.resolveProfileRequest(r, interaction.Payload, session)
	request := target.policy
	if err != nil {
		http.Error(w, "Invalid profile request", http.StatusForbidden)
		return
	}
	if request.ForceMFA && session.AuthenticationMethod != "mfa" {
		http.Error(w, "Invalid profile request", http.StatusForbidden)
		return
	}
	if request.MaxAgeSeconds != nil {
		maxAge := *request.MaxAgeSeconds
		if maxAge > 0 && session.CreatedAt.Add(time.Duration(maxAge)*time.Second).Before(h.now()) {
			http.Error(w, "Invalid profile request", http.StatusForbidden)
			return
		}
	}
	allowed := map[string]bool{
		"csrf_token": true, "interaction": true, "given_name": true, "family_name": true,
		"preferred_username": true, "birthdate": true, "phone": true,
		"street": true, "zip": true, "city": true, "country": true, "tz": true,
	}
	for key := range r.PostForm {
		if !allowed[key] {
			http.Error(w, "Invalid profile request", http.StatusBadRequest)
			return
		}
	}
	for _, key := range []string{"csrf_token", "interaction", "given_name", "family_name", "preferred_username", "birthdate", "phone", "street", "zip", "city", "country", "tz"} {
		if len(r.PostForm[key]) > 1 {
			http.Error(w, "Invalid profile request", http.StatusBadRequest)
			return
		}
	}
	givenName := optionalFormValue(r, "given_name")
	familyName := optionalFormValue(r, "family_name")
	preferredUsername := optionalFormValue(r, "preferred_username")
	userValues := &identity.UserValuesRequest{
		Birthdate: optionalFormValue(r, "birthdate"),
		Phone:     optionalFormValue(r, "phone"),
		Street:    optionalFormValue(r, "street"),
		ZIP:       optionalFormValue(r, "zip"),
		City:      optionalFormValue(r, "city"),
		Country:   optionalFormValue(r, "country"),
		Timezone:  optionalFormValue(r, "tz"),
	}
	update := identity.SelfProfileUpdate{
		GivenName:         givenName,
		FamilyName:        familyName,
		PreferredUsername: preferredUsername,
		UserValues:        userValues,
	}
	peerIP, peerOK := h.resolvePeerIP(r)
	if !peerOK {
		http.Error(w, "Invalid profile request", http.StatusBadRequest)
		return
	}
	interactionDigest, digestErr := browser.CanonicalTokenDigest(interactionToken)
	if digestErr != nil {
		http.Error(w, "Invalid profile request", http.StatusBadRequest)
		return
	}
	guard := func() (string, []any) {
		sessionGuardSQL, sessionGuardArgs := h.browser.SessionAuthorizationGuard(session, peerIP)
		interactionGuardSQL := `EXISTS (SELECT 1 FROM browser_authorization_interactions WHERE token_digest=? AND session_digest=? AND consumed_attempt IS NULL AND expires_at_unix_ms > ?)`
		interactionGuardArgs := []any{interactionDigest, session.ID, h.now().UnixMilli()}
		return sessionGuardSQL + ` AND ` + interactionGuardSQL, append(sessionGuardArgs, interactionGuardArgs...)
	}
	_, err = h.identity.UpdateSelfProfileWithGuard(r.Context(), session.Subject, update, policy, guard)
	if err != nil {
		if errors.Is(err, identity.ErrSelfProfileInvalid) || errors.Is(err, identity.ErrUserValuesPolicy) || errors.Is(err, identity.ErrRequiredUserValue) || errors.Is(err, identity.ErrPreferredUsernameUnavailable) {
			claims, claimsErr := h.identity.ProfileClaimsBySubject(r.Context(), session.Subject)
			if claimsErr != nil {
				http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
				return
			}
			csrf, csrfErr := browser.DeriveCSRFToken(sessionToken)
			if csrfErr != nil {
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			language := i18n.UILanguageFromRequest(r)
			fields := buildProfileFields(policy, claims, language)
			errMsg := err.Error()
			if errors.Is(err, identity.ErrPreferredUsernameUnavailable) {
				errMsg = "preferred username unavailable"
			}
			if language == "ko" {
				switch {
				case errors.Is(err, identity.ErrPreferredUsernameUnavailable):
					errMsg = "선호 사용자 이름을 사용할 수 없습니다"
				case errors.Is(err, identity.ErrRequiredUserValue):
					errMsg = "필수 프로필 항목을 모두 입력하세요"
				case errors.Is(err, identity.ErrSelfProfileInvalid), errors.Is(err, identity.ErrUserValuesPolicy):
					errMsg = "입력한 프로필 값이 서비스 정책에 맞지 않습니다"
				}
			}
			h.renderProfilePage(w, r, http.StatusBadRequest, request.RedirectURI, request.ClientID, interactionToken, csrf, language, errMsg, fields)
			return
		}
		if errors.Is(err, identity.ErrSelfProfileUnauthorized) {
			http.Error(w, "Invalid profile request", http.StatusForbidden)
			return
		}
		if errors.Is(err, identity.ErrSelfProfileConflict) {
			http.Error(w, "Invalid profile request", http.StatusConflict)
			return
		}
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	consumed, err := h.browser.ConsumeAuthorizationInteraction(r.Context(), sessionToken, interactionToken)
	if err != nil {
		http.Error(w, "Invalid profile request", http.StatusForbidden)
		return
	}
	targetAfterConsume, err := h.resolveProfileRequest(r, consumed.Payload, session)
	if err != nil || (targetAfterConsume.policy.ForceMFA && session.AuthenticationMethod != "mfa") {
		http.Error(w, "Invalid profile request", http.StatusForbidden)
		return
	}
	if targetAfterConsume.approval != nil {
		h.redirectApproval(w, targetAfterConsume.approval)
		return
	}
	needsConsent, consentErr := h.consentNeeded(r.Context(), session.Subject, targetAfterConsume.policy)
	if consentErr != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	if needsConsent {
		h.createConsentInteraction(w, r, sessionToken, targetAfterConsume.policy.RequestID, targetAfterConsume.original.URL.RequestURI())
		return
	}
	h.oauth.CompleteAuthorizationWithSession(w, targetAfterConsume.original, session.Subject, targetAfterConsume.policy.RequestedScopes, session.CreatedAt, session.ID, session.AuthenticationMethod)
}

// Profile handles GET/POST /auth/profile for profile continuation.
func (h *Handler) Profile(w http.ResponseWriter, r *http.Request) {
	securityHeaders(w)
	switch r.Method {
	case http.MethodGet:
		h.profileGET(w, r)
	case http.MethodPost:
		h.profilePOST(w, r)
	default:
		methodNotAllowed(w, http.MethodGet+", "+http.MethodPost)
	}
}

func optionalFormValue(r *http.Request, key string) *string {
	values, ok := r.PostForm[key]
	if !ok || len(values) != 1 {
		return nil
	}
	v := values[0]
	if v == "" {
		return nil
	}
	return &v
}

func buildProfileFields(policy identity.UserValuesPolicy, claims identity.ProfileClaims, language string) []profileField {
	cfg := policy.ConfigResponse()
	var fields []profileField
	label := func(en, ko string) string {
		if language == "ko" {
			return ko
		}
		return en
	}
	addField := func(name, fieldLabel, mode string, current *string, immutable bool) {
		f := profileField{Name: name, Label: fieldLabel, Required: mode == "required", Hidden: mode == "hidden"}
		if immutable && current != nil {
			f.Readonly = true
		}
		if current != nil {
			f.Value = *current
		}
		fields = append(fields, f)
	}
	addField("given_name", label("Given Name", "이름"), cfg.GivenName, claims.GivenName, false)
	addField("family_name", label("Family Name", "성"), cfg.FamilyName, claims.FamilyName, false)
	addField("preferred_username", label("Preferred Username", "선호 사용자 이름"), cfg.PreferredUsername.Mode, claims.PreferredUsername, cfg.PreferredUsername.Immutable && claims.PreferredUsername != nil)
	addField("birthdate", label("Birthdate", "생년월일"), cfg.Birthdate, claims.Birthdate, false)
	addField("phone", label("Phone", "전화번호"), cfg.Phone, claims.Phone, false)
	addField("street", label("Street", "도로명 주소"), cfg.Street, claims.Street, false)
	addField("zip", label("ZIP", "우편번호"), cfg.ZIP, claims.ZIP, false)
	addField("city", label("City", "도시"), cfg.City, claims.City, false)
	addField("country", label("Country", "국가"), cfg.Country, claims.Country, false)
	addField("tz", label("Timezone", "시간대"), cfg.Timezone, claims.Timezone, false)
	return fields
}

// Profile continuations are bound to the already authenticated session and
// subject. An initial approval-login payload is not a profile continuation.
func (h *Handler) resolveProfileRequest(r *http.Request, payload []byte, session browser.Session) (authenticationRequest, error) {
	target, err := h.resolveAuthenticationRequest(r, payload)
	if err != nil {
		return authenticationRequest{}, err
	}
	if target.approval != nil && target.approval.ProfileSubject != session.Subject {
		return authenticationRequest{}, errors.New("invalid profile subject")
	}
	return target, nil
}
