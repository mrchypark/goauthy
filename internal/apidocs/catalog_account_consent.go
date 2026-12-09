package apidocs

import (
	"net/http"

	"github.com/getkin/kin-openapi/openapi3"
)

func addAccountConsentOperations(doc *openapi3.T) error {
	str := openapi3.NewStringSchema()
	grant := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"client_id": str, "scopes": openapi3.NewArraySchema().WithItems(str),
		"granted_at_unix_ms": openapi3.NewInt64Schema().WithMin(0), "updated_at_unix_ms": openapi3.NewInt64Schema().WithMin(0),
	}).WithRequired([]string{"client_id", "scopes", "granted_at_unix_ms", "updated_at_unix_ms"})
	browserRead := &openapi3.SecurityRequirements{{"browserSession": {}}}
	browserWrite := &openapi3.SecurityRequirements{{"browserSession": {}, "csrfToken": {}}}
	list := &openapi3.Operation{OperationID: "listAccountConsentGrants", Summary: "List stored consent grants", Tags: []string{"Account consent"}, Security: browserRead, Responses: openapi3.NewResponses()}
	list.AddResponse(http.StatusOK, openapi3.NewResponse().WithDescription(http.StatusText(http.StatusOK)).WithJSONSchema(openapi3.NewArraySchema().WithItems(grant)))
	for _, status := range []int{401, 503} {
		list.AddResponse(status, openapi3.NewResponse().WithDescription(http.StatusText(status)))
	}
	doc.AddOperation("/auth/v1/account/consent", http.MethodGet, list)

	revoke := &openapi3.Operation{OperationID: "deleteAccountConsentGrant", Summary: "Revoke a stored consent grant", Tags: []string{"Account consent"}, Security: browserWrite, Responses: openapi3.NewResponses()}
	revoke.AddParameter(openapi3.NewPathParameter("id").WithSchema(str))
	revoke.AddResponse(http.StatusNoContent, openapi3.NewResponse().WithDescription(http.StatusText(http.StatusNoContent)))
	for _, status := range []int{400, 401, 404, 503} {
		revoke.AddResponse(status, openapi3.NewResponse().WithDescription(http.StatusText(status)))
	}
	doc.AddOperation("/auth/v1/account/consent/{id}", http.MethodDelete, revoke)

	get := &openapi3.Operation{OperationID: "consentGet", Summary: "Render the login consent screen", Tags: []string{"login"}, Security: browserRead, Responses: openapi3.NewResponses()}
	get.AddParameter(openapi3.NewQueryParameter("interaction").WithSchema(str).WithRequired(true))
	get.AddResponse(http.StatusOK, openapi3.NewResponse().WithDescription(http.StatusText(http.StatusOK)).WithContent(openapi3.Content{"text/html": {Schema: &openapi3.SchemaRef{Value: str}}}))
	for _, status := range []int{400, 403, 503} {
		get.AddResponse(status, openapi3.NewResponse().WithDescription(http.StatusText(status)))
	}
	doc.AddOperation("/auth/consent", http.MethodGet, get)

	post := &openapi3.Operation{OperationID: "consentPost", Summary: "Approve or deny a consent request", Tags: []string{"login"}, Security: browserWrite, Responses: openapi3.NewResponses()}
	formSchema := &openapi3.SchemaRef{Value: openapi3.NewObjectSchema().WithProperty("interaction", str).WithProperty("csrf_token", str).WithProperty("decision", str)}
	post.RequestBody = &openapi3.RequestBodyRef{Value: openapi3.NewRequestBody().WithRequired(true)}
	post.RequestBody.Value.Content = openapi3.Content{"application/x-www-form-urlencoded": openapi3.NewMediaType().WithSchemaRef(formSchema)}
	post.AddResponse(http.StatusSeeOther, openapi3.NewResponse().WithDescription("Authorization redirect"))
	for _, status := range []int{400, 403, 503} {
		post.AddResponse(status, openapi3.NewResponse().WithDescription(http.StatusText(status)))
	}
	doc.AddOperation("/auth/consent", http.MethodPost, post)
	return nil
}
