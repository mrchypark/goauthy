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
	methods := openapi3.NewArraySchema().WithMaxItems(2).WithItems(openapi3.NewStringSchema().WithEnum("password", "api_key"))
	providerIDs := openapi3.NewArraySchema().WithMaxItems(16).WithItems(openapi3.NewStringSchema().WithPattern(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`))
	definition := func(includeID, includeRevision bool, required ...string) *openapi3.Schema {
		props := map[string]*openapi3.Schema{
			"name": str, "identifier": openapi3.NewStringSchema().WithEnum("email", "username"),
			"registration_enabled": openapi3.NewBoolSchema(), "auth_methods": methods, "provider_ids": providerIDs, "fields": fields, "enabled": openapi3.NewBoolSchema(),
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
		"password_confirmation": openapi3.NewStringSchema().WithMinLength(8).WithMaxLength(128), "fields": openapi3.NewObjectSchema(),
	}).WithRequired([]string{"identifier"})
	register.Description = "Password and password_confirmation are required when the user table enables password authentication. API-key-only tables accept identifier and fields."
	login := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"identifier": str, "method": openapi3.NewStringSchema().WithEnum("password", "api_key"), "password": openapi3.NewStringSchema().WithMinLength(1).WithMaxLength(128), "api_key": openapi3.NewStringSchema(),
	}).WithRequired([]string{"identifier"})
	login.Description = "Supply password for password login or api_key for API-key login."
	session := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"access_token": str, "token_type": str, "expires_at": openapi3.NewDateTimeSchema(), "user": user,
	})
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
	resp := definition(true, true, "id", "name", "identifier", "registration_enabled", "auth_methods", "provider_ids", "fields", "enabled", "revision")
	providerOption := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{"id": str, "name": str, "logo_url": str}).WithRequired([]string{"id", "name"})
	add("GET", "/auth/v1/user-table-providers", "listUserTableProviders", "List enabled providers available to user tables", nil, openapi3.NewArraySchema().WithItems(providerOption), adminRead, 200)
	add("GET", "/auth/v1/user-tables", "listLoginCollections", "List user tables", nil, openapi3.NewArraySchema().WithItems(resp), adminRead, 200)
	add("POST", "/auth/v1/user-tables", "createLoginCollection", "Create a user table", definition(true, false, "id", "name", "identifier", "registration_enabled", "auth_methods", "provider_ids", "fields", "enabled"), resp, adminWrite, 201)
	add("GET", "/auth/v1/user-tables/{collection_id}", "getLoginCollection", "Read a user table", nil, resp, adminRead, 200)
	add("GET", "/auth/v1/user-tables/{collection_id}/users", "listLoginCollectionUsers", "List sanitized accounts in one user table", nil, openapi3.NewArraySchema().WithMaxItems(200).WithItems(user), adminRead, 200)
	add("PUT", "/auth/v1/user-tables/{collection_id}", "updateLoginCollection", "Replace a user table", definition(false, false, "name", "identifier", "registration_enabled", "auth_methods", "provider_ids", "fields", "enabled"), resp, adminWrite, 200)
	add("DELETE", "/auth/v1/user-tables/{collection_id}", "deleteLoginCollection", "Delete an unused user table", nil, nil, adminWrite, 204)
	add("GET", "/auth/v1/user-tables/{collection}/config", "getLoginCollectionConfig", "Read public user table configuration", nil, openapi3.NewObjectSchema(), public, 200)
	add("POST", "/auth/v1/user-tables/{collection}/register", "registerLoginCollectionUser", "Create an account in a user table", register, user, public, 201)
	add("POST", "/auth/v1/user-tables/{collection}/login", "loginLoginCollectionUser", "Sign in with an account and password", login, session, public, 200)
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
	return nil
}
