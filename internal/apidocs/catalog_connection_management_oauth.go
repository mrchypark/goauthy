package apidocs

import (
	"math"
	"net/http"

	"github.com/getkin/kin-openapi/openapi3"
)

// AddConnectionManagementOAuthCatalog documents the native OAuth bridge. The
// caller registers it with the native admin catalog beside the route wiring.
func AddConnectionManagementOAuthCatalog(doc *openapi3.T) error {
	str := openapi3.NewStringSchema()
	providerID := openapi3.NewStringSchema().WithMaxLength(64).WithPattern(`^[a-z0-9][a-z0-9_-]*$`)
	returnState := openapi3.NewStringSchema().WithMinLength(32).WithMaxLength(128).WithPattern(`^[A-Za-z0-9_-]+$`)
	path := func(name string) *openapi3.Parameter {
		return openapi3.NewPathParameter(name).WithRequired(true).WithSchema(str)
	}
	startBody := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"provider_id": providerID, "return_state": returnState,
		"reconnect_version": openapi3.NewInt64Schema().WithMin(1).WithMax(float64(math.MaxInt64)).WithExclusiveMax(true),
	}).WithRequired([]string{"provider_id", "return_state"})
	startResult := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"authorization_url": openapi3.NewStringSchema().WithFormat("uri"),
	}).WithRequired([]string{"authorization_url"})
	start := &openapi3.Operation{
		OperationID: "startConnectionManagementOAuth2",
		Summary:     "Start a fixed-return connection OAuth bridge",
		Description: "Configured client only, bearer endpoint. It requires a human Bearer token with goauthy.connections.write and the exact GOAUTHY_CONNECTIONS_RESOURCE audience. The owner derives only from the token. Cookies, Origin, query parameters, CSRF, DPoP, machine credentials, and token-exchange credentials are rejected. The supplied return_state is an opaque BFF-session value; the caller cannot select a callback destination. Optional reconnect_version is an explicit exact-version recovery only for the same provider in uncertain or revoked state. The endpoint first validates the provider and return binding, then makes at most one fenced uncertain-to-reconnecting transition. A reconnecting credential at the same version only receives a new bridge ticket. Ready credentials and stale version or provider bindings return 409; continuation never rotates the generation again. The response contains a one-use native browser authorization URL.",
		Tags:        []string{"Connections"},
		Security:    &openapi3.SecurityRequirements{{"bearerToken": {}}},
		Responses:   openapi3.NewResponses(),
	}
	start.RequestBody = &openapi3.RequestBodyRef{Value: openapi3.NewRequestBody().WithRequired(true).WithJSONSchema(startBody)}
	start.AddParameter(path("collection_id"))
	start.AddParameter(path("connection_id"))
	for _, code := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusNotFound, http.StatusConflict, http.StatusServiceUnavailable} {
		start.AddResponse(code, openapi3.NewResponse().WithDescription(http.StatusText(code)))
	}
	start.AddResponse(http.StatusOK, openapi3.NewResponse().WithDescription(http.StatusText(http.StatusOK)).WithJSONSchema(startResult))
	doc.AddOperation("/auth/v1/connection-management/connections/{collection_id}/{connection_id}/oauth2/start", http.MethodPost, start)

	authorize := &openapi3.Operation{
		OperationID: "authorizeConnectionManagementOAuth2",
		Summary:     "Consume a one-use bridge ticket",
		Description: "Public browser protocol route, intended for top-level browser navigation through ingress. A browser session is required. The server verifies exactly one active native browser session for the ticket owner; Bearer/API-key credentials, request bodies, and query parameters are rejected. The ticket is consumed before upstream OAuth starts and the route redirects only to the registered provider. It does not expose tokens, authorization codes, or callback destinations.",
		Tags:        []string{"Connections"},
		Security:    &openapi3.SecurityRequirements{{"browserSession": {}}},
		Responses:   openapi3.NewResponses(),
	}
	authorize.AddParameter(path("ticket"))
	for _, code := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusNotFound, http.StatusConflict, http.StatusServiceUnavailable} {
		authorize.AddResponse(code, openapi3.NewResponse().WithDescription(http.StatusText(code)))
	}
	authorize.AddResponse(http.StatusSeeOther, openapi3.NewResponse().WithDescription("Registered provider authorization URL"))
	doc.AddOperation("/auth/v1/connection-management/oauth2/authorize/{ticket}", http.MethodGet, authorize)
	return nil
}
