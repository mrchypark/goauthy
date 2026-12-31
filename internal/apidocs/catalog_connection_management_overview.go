package apidocs

import (
	"net/http"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
)

func addConnectionManagementOverviewOperation(doc *openapi3.T) error {
	str := openapi3.NewStringSchema()
	useGrant := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"id": str, "owner_subject": str, "collection_id": str, "connection_id": str,
		"consumer_display_label": str, "consumer_client_id": str, "mode": openapi3.NewStringSchema().WithEnum("proxy", "credential_delivery"),
		"purpose": openapi3.NewStringSchema().WithMaxLength(256), "resource": str, "generation": str,
		"consumer_generation": str, "provider_id": str, "connector_digest": str,
		"revision": openapi3.NewInt64Schema().WithMin(1), "provider_revision": openapi3.NewInt64Schema().WithMin(0),
		"expires_at_unix_ms": openapi3.NewInt64Schema(), "revoked": openapi3.NewBoolSchema(), "allow_workload": openapi3.NewBoolSchema(), "allow_refresh": openapi3.NewBoolSchema(),
	}).WithRequired([]string{"id", "owner_subject", "collection_id", "connection_id", "consumer_client_id", "mode", "purpose", "resource", "generation", "consumer_generation", "provider_id", "connector_digest", "revision", "provider_revision", "expires_at_unix_ms", "revoked"})
	oauth2 := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"connected": openapi3.NewBoolSchema(), "state": str, "version": openapi3.NewInt64Schema().WithMin(0),
		"provider_display_label": str, "provider_id": str, "account_id": str, "scopes": openapi3.NewArraySchema().WithMaxItems(64).WithItems(str),
	}).WithRequired([]string{"connected", "state", "version", "provider_id", "account_id", "scopes"})
	apiKey := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"registered": openapi3.NewBoolSchema(), "version": openapi3.NewInt64Schema().WithMin(0),
	}).WithRequired([]string{"registered", "version"})
	connection := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"id": str, "collection_id": str, "owner_subject": str, "revision": openapi3.NewInt64Schema().WithMin(1), "generation": str, "name": str,
		"oauth2":  oauth2.WithNullable(),
		"api_key": apiKey.WithNullable(),
		"uses":    openapi3.NewArraySchema().WithMaxItems(256).WithItems(useGrant),
	}).WithRequired([]string{"id", "collection_id", "owner_subject", "revision", "name", "oauth2", "uses"})
	collection := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"id": str, "name": str, "auth_method": openapi3.NewStringSchema().WithEnum("oauth2", "api_key", "device_flow"),
		"enabled": openapi3.NewBoolSchema(), "revision": openapi3.NewInt64Schema().WithMin(1),
		"providers":   openapi3.NewArraySchema().WithMaxItems(32).WithItems(openapi3.NewStringSchema().WithMaxLength(64).WithPattern(`^[a-z0-9][a-z0-9_-]*$`)),
		"connections": openapi3.NewArraySchema().WithMaxItems(64).WithItems(connection),
	}).WithRequired([]string{"id", "name", "auth_method", "enabled", "revision", "providers", "connections"})
	response := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"collections": openapi3.NewArraySchema().WithItems(collection),
	}).WithRequired([]string{"collections"})
	op := &openapi3.Operation{OperationID: "getConnectionManagementOverview", Summary: "Get connection management overview", Tags: []string{"Connections"}, Security: &openapi3.SecurityRequirements{{"bearerToken": {}}}, Responses: openapi3.NewResponses()}
	op.Description = "Configured client only, metadata-only connection overview. Requires a human Bearer token with goauthy.connections.read and the exact configured GOAUTHY_CONNECTIONS_RESOURCE audience. The owner is derived only from the token. Cookies, Origin, query parameters, request bodies, CSRF, machine tokens, token exchange, and DPoP are rejected. OAuth providers are never called. Connection metadata, credentials, tokens, and client secrets are never returned. Responses are capped at 64 connections, 256 uses per connection, and 1 MiB; an exceeded cap returns 503 without a partial response."
	for _, code := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusServiceUnavailable} {
		op.AddResponse(code, openapi3.NewResponse().WithDescription(http.StatusText(code)))
	}
	op.AddResponse(http.StatusOK, openapi3.NewResponse().WithDescription(http.StatusText(http.StatusOK)).WithJSONSchema(response))
	doc.AddOperation("/auth/v1/connection-management/overview", http.MethodGet, op)
	return nil
}

func addConnectionManagementMutationOperations(doc *openapi3.T) error {
	str := openapi3.NewStringSchema()
	newAPIKeyStatus := func() *openapi3.Schema {
		return openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
			"registered": openapi3.NewBoolSchema(), "version": openapi3.NewInt64Schema().WithMin(0),
		}).WithRequired([]string{"registered", "version"})
	}
	apiKeyInput := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"api_key": openapi3.NewStringSchema().WithMinLength(1).WithMaxLength(2048), "version": openapi3.NewInt64Schema().WithMin(0), "connector_digest": str,
	}).WithRequired([]string{"api_key", "version"})
	connection := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"id": str, "collection_id": str, "owner_subject": str, "revision": openapi3.NewInt64Schema().WithMin(1), "generation": str, "name": str,
		"oauth2": openapi3.NewObjectSchema().WithNullable(), "api_key": newAPIKeyStatus().WithNullable(), "uses": openapi3.NewArraySchema().WithMaxItems(256).WithItems(openapi3.NewObjectSchema()),
	}).WithRequired([]string{"id", "collection_id", "owner_subject", "revision", "name", "oauth2", "uses"})
	connectionInput := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"definition_revision": openapi3.NewInt64Schema().WithMin(1), "name": openapi3.NewStringSchema().WithMinLength(1).WithMaxLength(256),
	}).WithRequired([]string{"definition_revision", "name"})
	grantInput := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"consumer_client_id": str, "mode": openapi3.NewStringSchema().WithEnum("credential_delivery"), "purpose": openapi3.NewStringSchema().WithMinLength(1).WithMaxLength(256),
		"expires_at_unix_ms": openapi3.NewInt64Schema(), "credential_version": openapi3.NewInt64Schema().WithMin(1), "allow_workload": openapi3.NewBoolSchema(), "allow_refresh": openapi3.NewBoolSchema(), "connector_digest": str,
	}).WithRequired([]string{"consumer_client_id", "mode", "purpose", "expires_at_unix_ms", "credential_version"})
	grantUpdate := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"purpose": openapi3.NewStringSchema().WithMinLength(1).WithMaxLength(256), "expires_at_unix_ms": openapi3.NewInt64Schema(), "allow_workload": openapi3.NewBoolSchema(), "allow_refresh": openapi3.NewBoolSchema(), "credential_version": openapi3.NewInt64Schema().WithMin(1),
	}).WithRequired([]string{"purpose", "expires_at_unix_ms", "allow_refresh", "credential_version"})
	grant := openapi3.NewObjectSchema().WithoutAdditionalProperties().WithProperties(map[string]*openapi3.Schema{
		"id": str, "owner_subject": str, "collection_id": str, "connection_id": str, "consumer_client_id": str, "mode": str, "purpose": str, "resource": str,
		"generation": str, "consumer_generation": str, "provider_id": str, "connector_digest": str, "revision": openapi3.NewInt64Schema().WithMin(1), "provider_revision": openapi3.NewInt64Schema().WithMin(0), "expires_at_unix_ms": openapi3.NewInt64Schema(), "revoked": openapi3.NewBoolSchema(), "allow_workload": openapi3.NewBoolSchema(), "allow_refresh": openapi3.NewBoolSchema(),
	}).WithRequired([]string{"id", "owner_subject", "collection_id", "connection_id", "consumer_client_id", "mode", "purpose", "resource", "generation", "consumer_generation", "provider_id", "connector_digest", "revision", "provider_revision", "expires_at_unix_ms", "revoked"})
	security := &openapi3.SecurityRequirements{{"bearerToken": {}}}
	base := "Configured client only, management route. Requires a human Bearer token with goauthy.connections.write and the exact GOAUTHY_CONNECTIONS_RESOURCE audience. Owner derives only from the token. Cookies, Origin, query parameters, CSRF, DPoP and machine or token-exchange credentials are rejected. Browser OAuth registration and callbacks stay on browser-session plus CSRF routes."
	add := func(path, method, id string, body, response *openapi3.Schema, status int, cas bool) {
		op := &openapi3.Operation{OperationID: id, Summary: id, Description: base, Tags: []string{"Connections"}, Security: security, Responses: openapi3.NewResponses()}
		for _, name := range []string{"collection_id", "connection_id", "grant_id"} {
			if strings.Contains(path, "{"+name+"}") {
				op.AddParameter(openapi3.NewPathParameter(name).WithSchema(str))
			}
		}
		if body != nil {
			op.RequestBody = &openapi3.RequestBodyRef{Value: openapi3.NewRequestBody().WithRequired(true).WithJSONSchema(body)}
		}
		if cas {
			op.AddParameter(openapi3.NewHeaderParameter("If-Match").WithRequired(true).WithSchema(openapi3.NewStringSchema().WithPattern(`^"[1-9][0-9]*"$`)))
			op.AddResponse(http.StatusPreconditionRequired, openapi3.NewResponse().WithDescription(http.StatusText(http.StatusPreconditionRequired)))
		}
		for _, code := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusNotFound, http.StatusConflict, http.StatusServiceUnavailable} {
			op.AddResponse(code, openapi3.NewResponse().WithDescription(http.StatusText(code)))
		}
		out := openapi3.NewResponse().WithDescription(http.StatusText(status))
		if response != nil {
			out.WithJSONSchema(response)
			out.Headers = openapi3.Headers{"ETag": {Value: &openapi3.Header{Schema: &openapi3.SchemaRef{Value: str}, Description: "Strong quoted revision"}}}
		}
		op.AddResponse(status, out)
		doc.AddOperation(path, method, op)
	}
	connections := "/auth/v1/connection-management/connections/{collection_id}"
	connectionByID := connections + "/{connection_id}"
	apiKeyPath := connectionByID + "/api-key"
	grants := connectionByID + "/grants"
	grantByID := grants + "/{grant_id}"
	add(connections, http.MethodPost, "createManagedConnection", connectionInput, connection, http.StatusCreated, false)
	add(connectionByID, http.MethodPut, "updateManagedConnection", connectionInput, connection, http.StatusOK, true)
	add(apiKeyPath, http.MethodPut, "putManagedConnectionAPIKey", apiKeyInput, newAPIKeyStatus(), http.StatusOK, false)
	add(apiKeyPath, http.MethodDelete, "revokeManagedConnectionAPIKey", nil, newAPIKeyStatus(), http.StatusOK, true)
	add(grants, http.MethodPost, "createManagedConnectionGrant", grantInput, grant, http.StatusCreated, false)
	add(grantByID, http.MethodPut, "updateManagedConnectionGrant", grantUpdate, grant, http.StatusOK, true)
	add(grantByID, http.MethodDelete, "revokeManagedConnectionGrant", nil, nil, http.StatusNoContent, true)
	return nil
}
