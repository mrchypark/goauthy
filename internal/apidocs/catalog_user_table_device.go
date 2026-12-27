package apidocs

import (
	"net/http"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
)

func addUserTableDeviceOperations(doc *openapi3.T) {
	prefix := "/auth/user-tables/{collection}/device"
	for _, operation := range []struct{ method, path, summary string }{
		{"GET", prefix + "/verify", "Review a device request with a table account"},
		{"POST", prefix + "/verify", "Approve or deny a reviewed device request"},
		{"POST", prefix + "/mfa/start", "Begin table device MFA"},
		{"POST", prefix + "/mfa/finish", "Finish table device MFA"},
		{"POST", prefix + "/mfa/totp", "Verify table device TOTP MFA"},
		{"GET", prefix + "/provider/{provider}/start", "Verify table device MFA with a trusted provider"},
	} {
		op := &openapi3.Operation{OperationID: operation.method + operation.path, Summary: operation.summary, Description: "Uses the selected table's browser session cookie. Login returns to the same table's device review. Approval requires the code-bound review CSRF token. MFA requires the table CSRF cookie and matching X-CSRF-Token, an active table session, and a pending device request bound to the same table.", Tags: []string{"User tables"}, Responses: openapi3.NewResponses()}
		op.AddParameter(openapi3.NewPathParameter("collection").WithSchema(openapi3.NewStringSchema()))
		if strings.Contains(operation.path, "{provider}") {
			op.AddParameter(openapi3.NewPathParameter("provider").WithSchema(openapi3.NewStringSchema()))
		}
		if operation.method == "GET" || strings.Contains(operation.path, "/mfa/") {
			op.AddParameter(openapi3.NewQueryParameter("user_code").WithRequired(strings.Contains(operation.path, "/mfa/") || strings.Contains(operation.path, "/provider/")).WithSchema(openapi3.NewStringSchema()))
		}
		if operation.method == "GET" && strings.HasSuffix(operation.path, "/verify") {
			op.AddParameter(openapi3.NewQueryParameter("done").WithDescription("Render the post-decision completion page (mutually exclusive with user_code)").WithSchema(openapi3.NewStringSchema().WithEnum("1")))
		}
		if strings.Contains(operation.path, "/mfa/") {
			op.AddParameter(openapi3.NewHeaderParameter("X-CSRF-Token").WithRequired(true).WithSchema(openapi3.NewStringSchema()))
		}
		if strings.HasSuffix(operation.path, "/finish") {
			op.AddParameter(openapi3.NewHeaderParameter("GoAuthy-WebAuthn-Ceremony").WithRequired(true).WithSchema(openapi3.NewStringSchema()))
			op.RequestBody = &openapi3.RequestBodyRef{Value: openapi3.NewRequestBody().WithRequired(true).WithJSONSchema(openapi3.NewObjectSchema())}
		} else if operation.method == "POST" && strings.HasSuffix(operation.path, "/verify") {
			op.RequestBody = &openapi3.RequestBodyRef{Value: openapi3.NewRequestBody().WithRequired(true).WithSchema(openapi3.NewObjectSchema().WithProperties(map[string]*openapi3.Schema{"csrf_token": openapi3.NewStringSchema(), "user_code": openapi3.NewStringSchema(), "action": openapi3.NewStringSchema().WithEnum("approve", "deny")}).WithRequired([]string{"csrf_token", "user_code", "action"}), []string{"application/x-www-form-urlencoded"})}
		}
		status := http.StatusOK
		if strings.HasSuffix(operation.path, "/finish") {
			status = http.StatusNoContent
		} else if operation.method == "POST" && strings.HasSuffix(operation.path, "/verify") {
			status = http.StatusSeeOther
			op.Description += " On success, responds with 303 See Other to ?done=1 with a short-lived signed completion cookie."
		}
		op.AddResponse(status, openapi3.NewResponse().WithDescription(http.StatusText(status)))
		for _, code := range []int{303, 400, 401, 403, 404, 409, 429, 503} {
			op.AddResponse(code, openapi3.NewResponse().WithDescription(http.StatusText(code)))
		}
		doc.AddOperation(operation.path, operation.method, op)
	}
}
