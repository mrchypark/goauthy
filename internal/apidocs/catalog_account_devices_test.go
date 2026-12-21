package apidocs

import (
	"context"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
)

func testOpenAPISecuritySchemes() openapi3.SecuritySchemes {
	return openapi3.SecuritySchemes{
		"browserSession": &openapi3.SecuritySchemeRef{Value: openapi3.NewSecurityScheme().WithType("apiKey").WithIn("cookie").WithName("goauthy_session")},
		"csrfToken":      &openapi3.SecuritySchemeRef{Value: openapi3.NewSecurityScheme().WithType("apiKey").WithIn("header").WithName("X-CSRF-Token")},
		"bearerToken":    &openapi3.SecuritySchemeRef{Value: openapi3.NewSecurityScheme().WithType("http").WithScheme("bearer")},
		"apiKey":         &openapi3.SecuritySchemeRef{Value: openapi3.NewSecurityScheme().WithType("apiKey").WithIn("header").WithName("Authorization")},
	}
}

func TestAccountDeviceCatalogContract(t *testing.T) {
	doc := &openapi3.T{OpenAPI: "3.0.3", Info: &openapi3.Info{Title: "test", Version: "test"}, Paths: openapi3.NewPaths(), Components: &openapi3.Components{Schemas: openapi3.Schemas{}, SecuritySchemes: testOpenAPISecuritySchemes()}}
	if err := addAccountDeviceOperations(doc); err != nil {
		t.Fatal(err)
	}
	get := doc.Paths.Value("/auth/v1/account/devices").Get
	if get == nil || get.Security == nil || (*get.Security)[0]["browserSession"] == nil {
		t.Fatal("device list missing browser security")
	}
	del := doc.Paths.Value("/auth/v1/account/devices/{id}").Delete
	if del == nil || del.Security == nil || (*del.Security)[0]["csrfToken"] == nil {
		t.Fatal("device delete missing csrf security")
	}
	if err := doc.Validate(context.Background()); err != nil {
		t.Fatal(err)
	}
}
