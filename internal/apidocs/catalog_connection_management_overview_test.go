package apidocs

import (
	"context"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
)

func TestConnectionManagementOverviewCatalogContract(t *testing.T) {
	doc := &openapi3.T{OpenAPI: "3.0.3", Info: &openapi3.Info{Title: "test", Version: "test"}, Paths: openapi3.NewPaths(), Components: &openapi3.Components{Schemas: openapi3.Schemas{}, SecuritySchemes: testOpenAPISecuritySchemes()}}
	if err := addConnectionManagementOverviewOperation(doc); err != nil {
		t.Fatal(err)
	}
	op := doc.Paths.Value("/auth/v1/connection-management/overview").Get
	if op == nil || op.Security == nil || !strings.Contains(op.Description, "Configured client only") || !strings.Contains(op.Description, "GOAUTHY_CONNECTIONS_RESOURCE") {
		t.Fatalf("overview operation incomplete: %#v", op)
	}
	if op.Responses.Status(200) == nil || op.Responses.Status(503) == nil {
		t.Fatal("overview response contract incomplete")
	}
	if err := doc.Validate(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestConnectionManagementMutationCatalogContract(t *testing.T) {
	doc := &openapi3.T{OpenAPI: "3.0.3", Info: &openapi3.Info{Title: "test", Version: "test"}, Paths: openapi3.NewPaths(), Components: &openapi3.Components{Schemas: openapi3.Schemas{}, SecuritySchemes: testOpenAPISecuritySchemes()}}
	if err := addConnectionManagementMutationOperations(doc); err != nil {
		t.Fatal(err)
	}
	connection := doc.Paths.Value("/auth/v1/connection-management/connections/{collection_id}")
	grant := doc.Paths.Value("/auth/v1/connection-management/connections/{collection_id}/{connection_id}/grants/{grant_id}")
	if connection == nil || connection.Post == nil || grant == nil || grant.Put == nil || grant.Delete == nil || grant.Put.Parameters.GetByInAndName("header", "If-Match") == nil {
		t.Fatal("management mutation routes incomplete")
	}
	if !strings.Contains(grant.Put.Description, "GOAUTHY_CONNECTIONS_RESOURCE") || !strings.Contains(grant.Put.Description, "Configured client only") {
		t.Fatalf("missing boundary documentation: %s", grant.Put.Description)
	}
	if err := doc.Validate(context.Background()); err != nil {
		t.Fatal(err)
	}
}
