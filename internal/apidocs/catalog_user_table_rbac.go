package apidocs

import (
	"net/http"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
)

func addUserTableRBACOperations(doc *openapi3.T) {
	str := openapi3.NewStringSchema()
	names := openapi3.NewArraySchema().WithItems(str)
	entity := openapi3.NewObjectSchema().WithProperties(map[string]*openapi3.Schema{"id": str, "name": str, "meta": openapi3.NewObjectSchema(), "revision": openapi3.NewInt64Schema().WithMin(1)})
	membership := openapi3.NewObjectSchema().WithProperties(map[string]*openapi3.Schema{"id": str, "roles": names, "groups": names, "revision": openapi3.NewInt64Schema().WithMin(1)})
	add := func(method, path, id, summary string, body, response *openapi3.Schema) {
		security := &openapi3.SecurityRequirements{{"browserSession": {}}}
		if method != http.MethodGet {
			security = &openapi3.SecurityRequirements{{"browserSession": {}, "csrfToken": {}}}
		}
		op := &openapi3.Operation{OperationID: id, Summary: summary, Description: "Requires a global GoAuthy administrator (goauthy_admin) or a table-scoped delegated _admin role (goauthy_admin:user_table:{collection_id}). All accounts, roles, groups, and memberships belong to the selected service table. Service roles do not grant GoAuthy management authority. Role and group PUT/DELETE require an If-Match revision header (428 when missing, 409 when stale).", Tags: []string{"User tables"}, Security: security, Responses: openapi3.NewResponses()}
		for _, parameter := range []string{"collection_id", "id", "user_id"} {
			if strings.Contains(path, "{"+parameter+"}") {
				op.AddParameter(openapi3.NewPathParameter(parameter).WithSchema(str))
			}
		}
		if body != nil {
			op.RequestBody = &openapi3.RequestBodyRef{Value: openapi3.NewRequestBody().WithRequired(true).WithJSONSchema(body)}
		}
		result := openapi3.NewResponse().WithDescription("Operation completed")
		if response != nil {
			result.WithJSONSchema(response)
		}
		op.AddResponse(http.StatusOK, result)
		for _, status := range []int{400, 401, 404, 409, 428, 503} {
			op.AddResponse(status, openapi3.NewResponse().WithDescription(http.StatusText(status)))
		}
		doc.AddOperation(path, method, op)
	}
	for _, kind := range []string{"roles", "groups"} {
		path := "/auth/v1/user-tables/{collection_id}/" + kind
		singular := strings.TrimSuffix(kind, "s")
		input := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{singular: str, "meta": openapi3.NewObjectSchema()}).WithRequired([]string{singular})
		add("GET", path, "listUserTable"+kind, "List table "+kind, nil, openapi3.NewArraySchema().WithItems(entity))
		add("POST", path, "createUserTable"+singular, "Create a table "+singular, input, entity)
		add("GET", path+"/{id}", "getUserTable"+singular, "Read a table "+singular, nil, entity)
		add("PUT", path+"/{id}", "updateUserTable"+singular, "Update a table "+singular, input, entity)
		add("DELETE", path+"/{id}", "deleteUserTable"+singular, "Delete a table "+singular, nil, nil)
	}
	path := "/auth/v1/user-tables/{collection_id}/users/{user_id}/memberships"
	add("GET", path, "getUserTableMemberships", "Read table account roles and groups", nil, membership)
	patch := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{"roles": names, "groups": names})
	patch.Description = "Omitted memberships are preserved. A supplied array replaces that membership set. An empty array removes all memberships in that set."
	add("PATCH", path, "patchUserTableMemberships", "Update table account roles and groups", patch, membership)
	mfaPath := "/auth/v1/user-tables/{collection_id}/users/{user_id}/mfa"
	state := openapi3.NewObjectSchema().WithProperties(map[string]*openapi3.Schema{"factors": openapi3.NewArraySchema().WithItems(openapi3.NewObjectSchema()), "ever_enrolled": openapi3.NewBoolSchema(), "recovery_until": openapi3.NewDateTimeSchema()})
	add("GET", mfaPath, "getUserTableMFA", "Read account MFA factors and recovery status", nil, state)
	add("POST", mfaPath+"/reset", "resetUserTableMFA", "Reset local MFA and open bounded re-enrollment", nil, state)
	doc.Paths.Value(mfaPath + "/reset").Post.Description = "Requires a GoAuthy administrator browser session and CSRF token. Removes passkeys, invalidates prior MFA evidence and account sessions, and opens a 15-minute one-use re-enrollment window after primary sign-in. Reset is not authentication evidence."
}
