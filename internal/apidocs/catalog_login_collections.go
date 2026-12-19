package apidocs

import (
	"net/http"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
)

func addLoginCollectionOperations(doc *openapi3.T) error {
	str := openapi3.NewStringSchema()
	field := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"name": str, "label": str, "type": openapi3.NewStringSchema().WithEnum("string", "email", "url", "number", "boolean", "date", "select"),
		"required": openapi3.NewBoolSchema(), "max_length": openapi3.NewIntegerSchema().WithMin(0).WithMax(1024),
		"options": openapi3.NewArraySchema().WithItems(str),
	}).WithRequired([]string{"name", "type", "required"})
	fields := openapi3.NewArraySchema().WithMaxItems(32).WithItems(field)
	methods := openapi3.NewArraySchema().WithMaxItems(4).WithItems(openapi3.NewStringSchema().WithEnum("password", "api_key", "passkey", "email_otp"))
	providerIDs := openapi3.NewArraySchema().WithMaxItems(16).WithItems(openapi3.NewStringSchema().WithPattern(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`))
	definition := func(includeID, includeRevision bool, required ...string) *openapi3.Schema {
		props := map[string]*openapi3.Schema{
			"name": str, "identifier": openapi3.NewStringSchema().WithEnum("email", "username"),
			"registration_enabled": openapi3.NewBoolSchema(), "oidc_enabled": openapi3.NewBoolSchema(), "force_mfa": openapi3.NewBoolSchema(), "auth_methods": methods, "provider_ids": providerIDs, "trusted_mfa_provider_ids": providerIDs, "fields": fields,
		}
		if includeID {
			props["id"] = str
		}
		if includeRevision {
			props["revision"] = openapi3.NewInt64Schema().WithMin(1)
		}
		return openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(props).WithRequired(required)
	}
	user := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"id": str, "collection_id": str, "identifier": str, "fields": openapi3.NewObjectSchema(), "disabled": openapi3.NewBoolSchema(), "created_at": openapi3.NewDateTimeSchema(), "api_key": openapi3.NewStringSchema(),
	})
	register := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"identifier": str, "password": openapi3.NewStringSchema().WithMinLength(8).WithMaxLength(128),
		"password_confirmation": openapi3.NewStringSchema().WithMinLength(8).WithMaxLength(128), "email_code": str, "fields": openapi3.NewObjectSchema(),
	}).WithRequired([]string{"identifier"})
	register.Description = "Password and password_confirmation are required when the user table enables password authentication. Tables with email OTP require a one-time signup email_code before credentials are issued."
	login := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"identifier": str, "method": openapi3.NewStringSchema().WithEnum("password", "api_key", "email_otp"), "password": openapi3.NewStringSchema().WithMinLength(1).WithMaxLength(128), "api_key": openapi3.NewStringSchema(), "code": str,
	}).WithRequired([]string{"identifier"})
	login.Description = "Supply password for password login, api_key for API-key login, or code for email_otp login."
	session := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"access_token": str, "token_type": str, "expires_at": openapi3.NewDateTimeSchema(), "user": user,
		"method": str, "mfa_required": openapi3.NewBoolSchema(), "pending_mfa": openapi3.NewBoolSchema(),
	})
	session.Description = "A pending_mfa session can only complete enrollment, reauthentication, and step-up, or sign out. Its login response omits user; ordinary account APIs require successful MFA."
	public := &openapi3.SecurityRequirements{}
	adminRead := &openapi3.SecurityRequirements{{"browserSession": {}}}
	adminWrite := &openapi3.SecurityRequirements{{"browserSession": {}, "csrfToken": {}}}
	bearer := &openapi3.SecurityRequirements{{"loginCollectionToken": {}}}
	add := func(method, path, id, summary string, body, response *openapi3.Schema, security *openapi3.SecurityRequirements, status int) {
		op := &openapi3.Operation{OperationID: id, Summary: summary, Tags: []string{"User tables"}, Security: security, Responses: openapi3.NewResponses()}
		if strings.Contains(path, "{collection_id}") {
			op.AddParameter(openapi3.NewPathParameter("collection_id").WithSchema(str))
		}
		if strings.Contains(path, "{collection}") {
			op.AddParameter(openapi3.NewPathParameter("collection").WithSchema(str))
		}
		if strings.Contains(path, "{provider}") {
			op.AddParameter(openapi3.NewPathParameter("provider").WithSchema(str))
		}
		if body != nil {
			op.RequestBody = &openapi3.RequestBodyRef{Value: openapi3.NewRequestBody().WithRequired(true).WithJSONSchema(body)}
		}
		if strings.Contains(path, "{collection_id}") && (method == http.MethodPut || method == http.MethodDelete) {
			op.AddParameter(openapi3.NewHeaderParameter("If-Match").WithRequired(true).WithSchema(openapi3.NewStringSchema().WithPattern(`^"[1-9][0-9]*"$`)))
			op.AddResponse(http.StatusPreconditionRequired, openapi3.NewResponse().WithDescription("Strong quoted If-Match revision required"))
		}
		if response != nil {
			resp := openapi3.NewResponse().WithDescription(http.StatusText(status))
			if status != http.StatusNoContent {
				resp.WithJSONSchema(response)
				resp.Headers = openapi3.Headers{"ETag": {Value: &openapi3.Header{Schema: &openapi3.SchemaRef{Value: str}, Description: "Strong quoted revision"}}}
			}
			op.AddResponse(status, resp)
		}
		for _, code := range []int{400, 401, 404, 409, 503} {
			op.AddResponse(code, openapi3.NewResponse().WithDescription(http.StatusText(code)))
		}
		doc.AddOperation(path, method, op)
	}
	resp := definition(true, true, "id", "name", "identifier", "registration_enabled", "auth_methods", "provider_ids", "fields", "revision")
	providerOption := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{"id": str, "name": str, "logo_url": str}).WithRequired([]string{"id", "name"})
	add("GET", "/auth/v1/user-table-providers", "listUserTableProviders", "List enabled providers available to user tables", nil, openapi3.NewArraySchema().WithItems(providerOption), adminRead, 200)
	add("GET", "/auth/v1/user-tables", "listLoginCollections", "List user tables", nil, openapi3.NewArraySchema().WithItems(resp), adminRead, 200)
	add("POST", "/auth/v1/user-tables", "createLoginCollection", "Create a user table", definition(true, false, "id", "name", "identifier", "registration_enabled", "auth_methods", "provider_ids", "fields"), resp, adminWrite, 201)
	add("GET", "/auth/v1/user-tables/{collection_id}", "getLoginCollection", "Read a user table", nil, resp, adminRead, 200)
	add("GET", "/auth/v1/user-tables/{collection_id}/users", "listLoginCollectionUsers", "List sanitized accounts in one user table", nil, openapi3.NewArraySchema().WithMaxItems(200).WithItems(user), adminRead, 200)
	add("PUT", "/auth/v1/user-tables/{collection_id}", "updateLoginCollection", "Replace a user table", definition(false, false, "name", "identifier", "registration_enabled", "auth_methods", "provider_ids", "fields"), resp, adminWrite, 200)
	add("DELETE", "/auth/v1/user-tables/{collection_id}", "deleteLoginCollection", "Delete an unused user table", nil, nil, adminWrite, 204)
	add("GET", "/auth/v1/user-tables/{collection}/config", "getLoginCollectionConfig", "Read public user table configuration", nil, openapi3.NewObjectSchema(), public, 200)
	add("POST", "/auth/v1/user-tables/{collection}/register", "registerLoginCollectionUser", "Create an account in a user table", register, user, public, 201)
	add("POST", "/auth/v1/user-tables/{collection}/login", "loginLoginCollectionUser", "Sign in with a user table account", login, session, public, 200)
	add("POST", "/auth/v1/user-tables/{collection}/email-otp/request", "requestLoginCollectionEmailOTP", "Request a user table email code", openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperty("identifier", str).WithRequired([]string{"identifier"}), nil, public, http.StatusAccepted)
	emailRequest := doc.Paths.Value("/auth/v1/user-tables/{collection}/email-otp/request").Post
	emailRequest.AddResponse(http.StatusAccepted, openapi3.NewResponse().WithDescription(http.StatusText(http.StatusAccepted)))
	emailRequest.Description = "Returns 202 whether or not the email address belongs to an active account."

	apiPrefix := "/auth/v1/user-tables/{collection}"
	signupCode := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperty("identifier", str).WithRequired([]string{"identifier"})
	add("POST", apiPrefix+"/register/email-otp/request", "requestLoginCollectionSignupCode", "Request a signup email code", signupCode, nil, public, http.StatusNoContent)
	doc.Paths.Value(apiPrefix+"/register/email-otp/request").Post.AddResponse(http.StatusNoContent, openapi3.NewResponse().WithDescription("Code request accepted"))

	add("POST", apiPrefix+"/email/verify/request", "requestLoginCollectionEmailVerification", "Request a code to verify the account email", openapi3.NewObjectSchema().WithoutAdditionalProperties(), nil, bearer, http.StatusNoContent)
	doc.Paths.Value(apiPrefix+"/email/verify/request").Post.AddResponse(http.StatusNoContent, openapi3.NewResponse().WithDescription("Verification code requested"))
	verifyEmail := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperty("code", str).WithRequired([]string{"code"})
	add("POST", apiPrefix+"/email/verify", "verifyLoginCollectionEmail", "Verify the account email in the current session", verifyEmail, user, bearer, http.StatusOK)

	reauth := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"method":   openapi3.NewStringSchema().WithEnum("password", "api_key", "email_otp"),
		"password": str, "api_key": str, "code": str, "send_code": openapi3.NewBoolSchema(),
	}).WithRequired([]string{"method"})
	add("POST", apiPrefix+"/reauth", "reauthenticateLoginCollection", "Verify the session owner's credential", reauth, nil, bearer, http.StatusNoContent)
	reauthOp := doc.Paths.Value(apiPrefix + "/reauth").Post
	reauthOp.AddResponse(http.StatusNoContent, openapi3.NewResponse().WithDescription("Identity confirmed for one credential change in this session"))
	reauthOp.AddResponse(http.StatusAccepted, openapi3.NewResponse().WithDescription("Email confirmation requested"))
	browserPrefix := "/auth/user-tables/{collection}"
	for _, route := range []struct{ method, operation, summary string }{
		{"GET", "resumeUserTableAuthorization", "Resume a user table authorization request"},
		{"POST", "decideUserTableAuthorization", "Submit consent for a user table authorization request"},
	} {
		path := browserPrefix + "/authorize"
		add(route.method, path, route.operation, route.summary, nil, nil, public, http.StatusSeeOther)
		op := doc.Paths.Value(path).GetOperation(route.method)
		op.Description = "Uses the pending authorization and session cookies for this user table."
		op.AddResponse(http.StatusOK, openapi3.NewResponse().WithDescription("Authorization interaction"))
		op.AddResponse(http.StatusSeeOther, openapi3.NewResponse().WithDescription("Continue authorization"))
	}
	add("POST", browserPrefix+"/reauth", "reauthenticateLoginCollectionBrowser", "Verify the session owner's credential from the account page", reauth, nil, public, http.StatusNoContent)
	browserReauth := doc.Paths.Value(browserPrefix + "/reauth").Post
	browserReauth.Description = "Uses the table session cookie and same-origin X-CSRF-Token."
	browserReauth.AddResponse(http.StatusNoContent, openapi3.NewResponse().WithDescription("Identity confirmed for one credential change in this session"))
	browserReauth.AddResponse(http.StatusAccepted, openapi3.NewResponse().WithDescription("Email confirmation requested"))
	add("POST", browserPrefix+"/email/verify/request", "requestLoginCollectionBrowserEmailVerification", "Request a code to verify the account email from the account page", openapi3.NewObjectSchema().WithoutAdditionalProperties(), nil, public, http.StatusNoContent)
	browserEmailRequest := doc.Paths.Value(browserPrefix + "/email/verify/request").Post
	browserEmailRequest.Description = "Uses the table session cookie and same-origin X-CSRF-Token."
	browserEmailRequest.AddResponse(http.StatusNoContent, openapi3.NewResponse().WithDescription("Verification code requested"))
	add("POST", browserPrefix+"/email/verify", "verifyLoginCollectionBrowserEmail", "Verify the account email from the account page", verifyEmail, user, public, http.StatusOK)
	doc.Paths.Value(browserPrefix + "/email/verify").Post.Description = "Uses the table session cookie and same-origin X-CSRF-Token."
	accountInput := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"identifier": str, "password": openapi3.NewStringSchema().WithMinLength(8).WithMaxLength(128), "fields": openapi3.NewObjectSchema(),
		"disabled": openapi3.NewBoolSchema(), "email_verified": openapi3.NewBoolSchema(),
	}).WithRequired([]string{"identifier"})
	accountInput.Description = "Creates an account without the public registration policy. Password is optional and requires the password method on the table."
	accountUpdate := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"identifier": str, "fields": openapi3.NewObjectSchema(), "disabled": openapi3.NewBoolSchema(), "email_verified": openapi3.NewBoolSchema(),
	})
	accountUpdate.Description = "Omitted members keep their current value. Disabling an account revokes its table and OIDC sessions."
	accountView := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"id": str, "collection_id": str, "identifier": str, "fields": openapi3.NewObjectSchema(), "disabled": openapi3.NewBoolSchema(),
		"email_verified": openapi3.NewBoolSchema(), "created_at": openapi3.NewDateTimeSchema(),
	})
	passwordReset := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"password": openapi3.NewStringSchema().WithMinLength(8).WithMaxLength(128), "password_confirmation": openapi3.NewStringSchema().WithMinLength(8).WithMaxLength(128),
	}).WithRequired([]string{"password", "password_confirmation"})
	passwordChange := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"current_password": str, "new_password": openapi3.NewStringSchema().WithMinLength(8).WithMaxLength(128), "new_password_confirmation": openapi3.NewStringSchema().WithMinLength(8).WithMaxLength(128),
	}).WithRequired([]string{"new_password", "new_password_confirmation"})
	passwordChange.Description = "An account with a password must supply current_password. An account without one must hold a fresh reauthentication proof."
	sessionInfo := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"id": str, "created_at": openapi3.NewDateTimeSchema(), "expires_at": openapi3.NewDateTimeSchema(), "method": str, "current": openapi3.NewBoolSchema(),
	})
	addAccountOp := func(method, path, id, summary string, body, response *openapi3.Schema, security *openapi3.SecurityRequirements, status int) {
		op := &openapi3.Operation{OperationID: id, Summary: summary, Tags: []string{"User tables"}, Security: security, Responses: openapi3.NewResponses()}
		for _, name := range []string{"collection_id", "collection", "user_id", "session_id"} {
			if strings.Contains(path, "{"+name+"}") {
				op.AddParameter(openapi3.NewPathParameter(name).WithSchema(str))
			}
		}
		if body != nil {
			op.RequestBody = &openapi3.RequestBodyRef{Value: openapi3.NewRequestBody().WithRequired(true).WithJSONSchema(body)}
		}
		if response != nil {
			resp := openapi3.NewResponse().WithDescription(http.StatusText(status))
			if status != http.StatusNoContent {
				resp.WithJSONSchema(response)
			}
			op.AddResponse(status, resp)
		}
		for _, code := range []int{400, 401, 404, 409, 503} {
			op.AddResponse(code, openapi3.NewResponse().WithDescription(http.StatusText(code)))
		}
		doc.AddOperation(path, method, op)
	}
	adminUserPrefix := "/auth/v1/user-tables/{collection_id}/users"
	addAccountOp("POST", adminUserPrefix, "createLoginCollectionAccount", "Create an account in a user table", accountInput, accountView, adminWrite, http.StatusCreated)
	addAccountOp("GET", adminUserPrefix+"/{user_id}", "getLoginCollectionAccount", "Read one account in a user table", nil, accountView, adminRead, http.StatusOK)
	addAccountOp("PUT", adminUserPrefix+"/{user_id}", "updateLoginCollectionAccount", "Update one account in a user table", accountUpdate, accountView, adminWrite, http.StatusOK)
	addAccountOp("DELETE", adminUserPrefix+"/{user_id}", "deleteLoginCollectionAccount", "Delete one account and its sessions", nil, nil, adminWrite, http.StatusNoContent)
	addAccountOp("POST", adminUserPrefix+"/{user_id}/password", "resetLoginCollectionAccountPassword", "Reset an account password and revoke its sessions", passwordReset, nil, adminWrite, http.StatusNoContent)
	addAccountOp("GET", adminUserPrefix+"/{user_id}/sessions", "listLoginCollectionAccountSessions", "List active sessions for an account", nil, openapi3.NewArraySchema().WithItems(sessionInfo), adminRead, http.StatusOK)
	addAccountOp("DELETE", adminUserPrefix+"/{user_id}/sessions", "revokeLoginCollectionAccountSessions", "Revoke every active session for an account", nil, nil, adminWrite, http.StatusNoContent)
	addAccountOp("DELETE", adminUserPrefix+"/{user_id}/sessions/{session_id}", "revokeLoginCollectionAccountSession", "Revoke one active session for an account", nil, nil, adminWrite, http.StatusNoContent)
	addAccountOp("POST", apiPrefix+"/password", "changeLoginCollectionPassword", "Change the signed-in account password", passwordChange, nil, bearer, http.StatusNoContent)
	addAccountOp("GET", apiPrefix+"/sessions", "listLoginCollectionSessions", "List the signed-in account sessions", nil, openapi3.NewArraySchema().WithItems(sessionInfo), bearer, http.StatusOK)
	addAccountOp("DELETE", apiPrefix+"/sessions", "revokeLoginCollectionSessions", "Revoke the other signed-in account sessions", nil, nil, bearer, http.StatusNoContent)
	addAccountOp("DELETE", apiPrefix+"/sessions/{session_id}", "revokeLoginCollectionSession", "Revoke one signed-in account session", nil, nil, bearer, http.StatusNoContent)
	addAccountOp("POST", browserPrefix+"/sessions/{session_id}", "revokeLoginCollectionSessionPage", "Revoke one signed-in account session from the account page", nil, nil, public, http.StatusSeeOther)

	assertion := openapi3.NewObjectSchema()
	start := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"public_key": openapi3.NewObjectSchema(), "ceremony": str, "expires_at": openapi3.NewDateTimeSchema(),
	}).WithRequired([]string{"public_key", "ceremony", "expires_at"})
	credential := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"name": str, "registered_at": openapi3.NewDateTimeSchema(), "last_used_at": openapi3.NewDateTimeSchema(), "user_verified": openapi3.NewBoolSchema(),
	}).WithRequired([]string{"name", "registered_at", "last_used_at", "user_verified"})
	passkeyName := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperty("name", str).WithRequired([]string{"name"})
	for _, route := range []struct {
		prefix, label string
		security      *openapi3.SecurityRequirements
		api           bool
	}{
		{"/auth/v1/user-tables/{collection}/webauthn", "API", public, true},
		{"/auth/user-tables/{collection}/webauthn", "Browser", public, false},
	} {
		loginStart := route.prefix + "/login/start"
		loginFinish := route.prefix + "/login/finish"
		registerStart := route.prefix + "/register/start"
		registerFinish := route.prefix + "/register/finish"
		credentials := route.prefix + "/credentials"
		add("POST", loginStart, "startLoginCollection"+route.label+"WebAuthnLogin", "Start discoverable passkey login", nil, start, route.security, http.StatusOK)
		loginStartOp := doc.Paths.Value(loginStart).Post
		loginStartOp.Description = "No request body. Starts a discoverable passkey ceremony and issues an HttpOnly flow cookie scoped to this login prefix."
		add("POST", loginFinish, "finishLoginCollection"+route.label+"WebAuthnLogin", "Finish passkey login", assertion, session, route.security, http.StatusOK)
		finishLoginOp := doc.Paths.Value(loginFinish).Post
		finishLoginOp.AddParameter(openapi3.NewHeaderParameter("GoAuthy-WebAuthn-Ceremony").WithRequired(true).WithSchema(str))
		finishLoginOp.Description = "Send the assertion in the JSON body and the ceremony code in GoAuthy-WebAuthn-Ceremony. The flow cookie from login start is required."
		add("POST", registerStart, "startLoginCollection"+route.label+"WebAuthnRegistration", "Start passkey registration", passkeyName, start, route.security, http.StatusOK)
		registerStartOp := doc.Paths.Value(registerStart).Post
		if route.api {
			registerStartOp.Security = bearer
		}
		registerStartOp.Description = "Requires a recently reauthenticated user table session. The API route uses a bearer token. The browser route uses the table session cookie and X-CSRF-Token."
		add("POST", registerFinish, "finishLoginCollection"+route.label+"WebAuthnRegistration", "Finish passkey registration", assertion, nil, route.security, http.StatusNoContent)
		finishRegisterOp := doc.Paths.Value(registerFinish).Post
		if route.api {
			finishRegisterOp.Security = bearer
		}
		finishRegisterOp.AddParameter(openapi3.NewHeaderParameter("GoAuthy-WebAuthn-Ceremony").WithRequired(true).WithSchema(str))
		finishRegisterOp.Description = "Consumes the current session’s confirmation for one credential change. Send the assertion in the JSON body and the ceremony code in GoAuthy-WebAuthn-Ceremony. The passkey name is bound to the ceremony."
		credentialSecurity := route.security
		if route.api {
			credentialSecurity = bearer
		}
		reauthStart := route.prefix + "/reauth/start"
		reauthFinish := route.prefix + "/reauth/finish"
		add("POST", reauthStart, "startLoginCollection"+route.label+"WebAuthnReauth", "Start passkey confirmation", nil, start, credentialSecurity, http.StatusOK)
		add("POST", reauthFinish, "finishLoginCollection"+route.label+"WebAuthnReauth", "Confirm the session owner with a passkey", assertion, nil, credentialSecurity, http.StatusNoContent)
		reauthFinishOp := doc.Paths.Value(reauthFinish).Post
		reauthFinishOp.AddParameter(openapi3.NewHeaderParameter("GoAuthy-WebAuthn-Ceremony").WithRequired(true).WithSchema(str))
		reauthFinishOp.AddResponse(http.StatusNoContent, openapi3.NewResponse().WithDescription("Identity confirmed for one credential change in this session"))
		add("GET", credentials, "listLoginCollection"+route.label+"WebAuthnCredentials", "List user table passkeys", nil, openapi3.NewArraySchema().WithItems(credential), credentialSecurity, http.StatusOK)
		add("DELETE", credentials, "deleteLoginCollection"+route.label+"WebAuthnCredential", "Delete a user table passkey", nil, nil, credentialSecurity, http.StatusNoContent)
		deleteOp := doc.Paths.Value(credentials).Delete
		deleteOp.AddParameter(openapi3.NewQueryParameter("name").WithRequired(true).WithSchema(str))
		deleteOp.Description = "Consumes the current session’s confirmation for one credential change. The API route requires a bearer token. The browser route accepts the table session cookie with same-origin X-CSRF-Token."
	}
	add("GET", "/auth/v1/user-tables/{collection}/me", "getLoginCollectionUser", "Read the account owning a user table session", nil, user, bearer, 200)
	add("POST", "/auth/v1/user-tables/{collection}/logout", "logoutLoginCollectionUser", "Revoke a user table session", nil, nil, bearer, 204)
	add("GET", "/auth/user-tables/{collection}/oidc/{provider}/start", "startUserTableProviderLogin", "Start provider sign-in or explicit provider linking for an account", nil, nil, public, http.StatusFound)
	for _, page := range []struct{ path, summary string }{
		{"/auth/user-tables/{collection}/signup", "Render the collection account creation form"},
		{"/auth/user-tables/{collection}/login", "Render the collection password login form"},
		{"/auth/user-tables/{collection}/account", "Render the signed-in collection account"},
	} {
		op := &openapi3.Operation{OperationID: strings.ReplaceAll(strings.Trim(page.path, "/"), "/", "."), Summary: page.summary, Tags: []string{"User tables"}, Responses: openapi3.NewResponses()}
		op.AddParameter(openapi3.NewPathParameter("collection").WithSchema(str))
		op.AddResponse(http.StatusOK, openapi3.NewResponse().WithDescription("HTML page").WithContent(openapi3.Content{"text/html": {Schema: &openapi3.SchemaRef{Value: str}}}))
		op.AddResponse(http.StatusSeeOther, openapi3.NewResponse().WithDescription("Redirect to the collection login or account page"))
		op.AddResponse(http.StatusNotFound, openapi3.NewResponse().WithDescription("Collection not found"))
		doc.AddOperation(page.path, "GET", op)
	}
	formPost := &openapi3.Operation{OperationID: "submitLoginCollectionForm", Summary: "Submit account creation, login, or logout with a CSRF token", Tags: []string{"User tables"}, Security: public, Responses: openapi3.NewResponses()}
	formPost.AddParameter(openapi3.NewPathParameter("collection").WithSchema(str))
	formPost.AddParameter(openapi3.NewPathParameter("mode").WithSchema(openapi3.NewStringSchema().WithEnum("signup", "login", "logout")))
	formPost.RequestBody = &openapi3.RequestBodyRef{Value: openapi3.NewRequestBody().WithRequired(true).WithSchema(openapi3.NewObjectSchema().WithProperties(map[string]*openapi3.Schema{
		"csrf_token": str, "identifier": str, "password": openapi3.NewStringSchema(), "password_confirmation": openapi3.NewStringSchema(),
	}), []string{"application/x-www-form-urlencoded"})}
	formPost.AddResponse(http.StatusSeeOther, openapi3.NewResponse().WithDescription("Login, signup, or logout completed"))
	for _, code := range []int{400, 401, 403, 404, 503} {
		formPost.AddResponse(code, openapi3.NewResponse().WithDescription(http.StatusText(code)).WithContent(openapi3.Content{"text/html": {Schema: &openapi3.SchemaRef{Value: str}}}))
	}
	doc.AddOperation("/auth/user-tables/{collection}/{mode}", "POST", formPost)

	mfaBinding := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{"client_id": str, "purpose": str}).WithRequired([]string{"client_id", "purpose"})
	for _, prefix := range []string{"/auth/v1/user-tables/{collection}/webauthn", "/auth/user-tables/{collection}/webauthn"} {
		add("POST", prefix+"/mfa/start", "startTableMFA"+prefix, "Begin a session-bound WebAuthn MFA assertion", mfaBinding, openapi3.NewObjectSchema(), bearer, 200)
		add("POST", prefix+"/mfa/finish", "finishTableMFA"+prefix, "Verify a session-bound WebAuthn MFA assertion", openapi3.NewObjectSchema(), openapi3.NewObjectSchema(), bearer, 200)
		finish := doc.Paths.Value(prefix + "/mfa/finish").Post
		finish.AddParameter(openapi3.NewHeaderParameter("GoAuthy-WebAuthn-Ceremony").WithRequired(true).WithSchema(str))
		finish.AddParameter(openapi3.NewQueryParameter("client_id").WithRequired(true).WithSchema(str))
		finish.AddParameter(openapi3.NewQueryParameter("purpose").WithRequired(true).WithSchema(str))
	}
	for _, method := range []string{"GET", "POST"} {
		path := "/auth/user-tables/{collection}/authorize/mfa"
		add(method, path, method+"TableOIDCMFA", "Complete additional authentication for a pending authorization", nil, openapi3.NewObjectSchema(), public, 200)
		op := doc.Paths.Value(path).GetOperation(method)
		op.AddParameter(openapi3.NewQueryParameter("request").WithRequired(true).WithSchema(str))
		op.Description = "Requires the selected table's session and the pending authorization's browser-binding cookie. POST additionally requires the table CSRF cookie and matching X-CSRF-Token."
		if method == "POST" {
			op.AddParameter(openapi3.NewQueryParameter("action").WithRequired(true).WithSchema(openapi3.NewStringSchema().WithEnum("start", "finish")))
			op.AddParameter(openapi3.NewHeaderParameter("X-CSRF-Token").WithRequired(true).WithSchema(str))
		}
	}
	addUserTableRBACOperations(doc)
	addUserTableDeviceOperations(doc)
	return nil
}
