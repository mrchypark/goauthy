package apidocs

import (
	"context"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
)

func TestConnectionManagementOAuthCatalog(t *testing.T) {
	t.Parallel()
	doc := &openapi3.T{OpenAPI: "3.0.3", Info: &openapi3.Info{Title: "test", Version: "test"}, Paths: openapi3.NewPaths(), Components: &openapi3.Components{Schemas: openapi3.Schemas{}, SecuritySchemes: testOpenAPISecuritySchemes()}}
	if err := AddConnectionManagementOAuthCatalog(doc); err != nil {
		t.Fatal(err)
	}
	start := doc.Paths.Value("/auth/v1/connection-management/connections/{collection_id}/{connection_id}/oauth2/start")
	if start == nil || start.Post == nil || start.Post.OperationID != "startConnectionManagementOAuth2" || !strings.Contains(start.Post.Description, "Configured client only") || start.Post.RequestBody == nil || start.Post.Parameters.GetByInAndName("path", "collection_id") == nil || start.Post.Parameters.GetByInAndName("path", "connection_id") == nil || start.Post.Security == nil || (*start.Post.Security)[0]["bearerToken"] == nil || start.Post.Responses.Status(400) == nil || start.Post.Responses.Status(503) == nil {
		t.Fatalf("start operation=%+v", start)
	}
	if start.Post.RequestBody.Value.Content["application/json"].Schema.Value.Properties["reconnect_version"] == nil || !strings.Contains(start.Post.Description, "uncertain") || !strings.Contains(start.Post.Description, "reconnecting") {
		t.Fatalf("start recovery contract=%+v", start.Post)
	}
	authorize := doc.Paths.Value("/auth/v1/connection-management/oauth2/authorize/{ticket}")
	if authorize == nil || authorize.Get == nil || authorize.Get.OperationID != "authorizeConnectionManagementOAuth2" || !strings.Contains(authorize.Get.Description, "browser session is required") || authorize.Get.Parameters.GetByInAndName("path", "ticket") == nil || authorize.Get.Security == nil || (*authorize.Get.Security)[0]["browserSession"] == nil || authorize.Get.Responses.Status(303) == nil || authorize.Get.Responses.Status(401) == nil {
		t.Fatalf("authorize operation=%+v", authorize)
	}
	if err := doc.Validate(context.Background()); err != nil {
		t.Fatal(err)
	}
	encoded, err := Document("https://issuer.example.test", Features{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), "startConnectionManagementOAuth2") || !strings.Contains(string(encoded), "authorizeConnectionManagementOAuth2") {
		t.Fatal("native document omitted connection-management OAuth operations")
	}
}
