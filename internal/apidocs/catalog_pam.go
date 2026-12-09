package apidocs

import (
	"net/http"

	"github.com/getkin/kin-openapi/openapi3"
)

func addPAMOperations(doc *openapi3.T) error {
	doc.Components.SecuritySchemes["pamBearer"] = &openapi3.SecuritySchemeRef{Value: &openapi3.SecurityScheme{Type: "http", Scheme: "bearer", Description: "Deployment PAM token from GOAUTHY_PAM_TOKEN_FILE."}}
	security := &openapi3.SecurityRequirements{{"pamBearer": {}}}
	str := openapi3.NewStringSchema()
	preflight := &openapi3.Operation{OperationID: "pamPreflight", Summary: "PAM endpoint capability", Tags: []string{"PAM"}, Security: security, Responses: openapi3.NewResponses()}
	preflight.AddResponse(http.StatusOK, openapi3.NewResponse().WithDescription(http.StatusText(http.StatusOK)).WithJSONSchema(openapi3.NewObjectSchema().WithProperty("version", openapi3.NewIntegerSchema()).WithProperty("login", str)))
	preflight.AddResponse(http.StatusUnauthorized, openapi3.NewResponse().WithDescription(http.StatusText(http.StatusUnauthorized)))
	doc.AddOperation("/pam/preflight", http.MethodGet, preflight)
	login := &openapi3.Operation{OperationID: "pamLogin", Summary: "Authenticate a PAM host login", Tags: []string{"PAM"}, Security: security, Responses: openapi3.NewResponses()}
	login.RequestBody = &openapi3.RequestBodyRef{Value: openapi3.NewRequestBody().WithRequired(true).WithJSONSchema(openapi3.NewObjectSchema().WithProperty("username", str).WithProperty("password", str))}
	user := openapi3.NewObjectSchema().WithProperty("subject", str).WithProperty("name", str).WithProperty("email", str).WithProperty("groups", openapi3.NewArraySchema().WithItems(str))
	login.AddResponse(http.StatusOK, openapi3.NewResponse().WithDescription(http.StatusText(http.StatusOK)).WithJSONSchema(openapi3.NewObjectSchema().WithProperty("user", user)))
	for _, status := range []int{400, 401, 403, 503} {
		login.AddResponse(status, openapi3.NewResponse().WithDescription(http.StatusText(status)))
	}
	doc.AddOperation("/pam/login", http.MethodPost, login)
	getent := &openapi3.Operation{OperationID: "pamGetent", Summary: "List PAM passwd or group entries", Tags: []string{"PAM"}, Security: security, Responses: openapi3.NewResponses()}
	getent.RequestBody = &openapi3.RequestBodyRef{Value: openapi3.NewRequestBody().WithRequired(true).WithJSONSchema(openapi3.NewObjectSchema().WithProperty("kind", openapi3.NewStringSchema().WithEnum("passwd", "group")))}
	passwd := openapi3.NewObjectSchema().WithProperty("name", str).WithProperty("uid", openapi3.NewInt64Schema()).WithProperty("gid", openapi3.NewInt64Schema()).WithProperty("gecos", str).WithProperty("home", str).WithProperty("shell", str)
	group := openapi3.NewObjectSchema().WithProperty("name", str).WithProperty("gid", openapi3.NewInt64Schema()).WithProperty("members", openapi3.NewArraySchema().WithItems(str))
	getent.AddResponse(http.StatusOK, openapi3.NewResponse().WithDescription(http.StatusText(http.StatusOK)).WithJSONSchema(openapi3.NewObjectSchema().WithProperty("passwd", openapi3.NewArraySchema().WithItems(passwd)).WithProperty("group", openapi3.NewArraySchema().WithItems(group))))
	for _, status := range []int{400, 401, 503} {
		getent.AddResponse(status, openapi3.NewResponse().WithDescription(http.StatusText(status)))
	}
	doc.AddOperation("/pam/getent", http.MethodPost, getent)
	return nil
}
