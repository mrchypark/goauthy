package apidocs

import (
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
)

func TestAccountConsentOperationsDocumented(t *testing.T) {
	doc := &openapi3.T{Paths: openapi3.NewPaths(), Components: &openapi3.Components{}}
	if err := addAccountConsentOperations(doc); err != nil {
		t.Fatal(err)
	}
	list := doc.Paths.Value("/auth/v1/account/consent")
	if list == nil || list.Get == nil || list.Get.OperationID != "listAccountConsentGrants" || list.Get.Responses.Status(200) == nil {
		t.Fatalf("consent list operation=%+v", list)
	}
	if list.Get.Security == nil || (*list.Get.Security)[0]["browserSession"] == nil {
		t.Fatal("consent list must require the browser session")
	}
	revoke := doc.Paths.Value("/auth/v1/account/consent/{id}")
	if revoke == nil || revoke.Delete == nil || len(revoke.Delete.Parameters) != 1 || revoke.Delete.Responses.Status(204) == nil {
		t.Fatalf("consent revoke operation=%+v", revoke)
	}
	page := doc.Paths.Value("/auth/consent")
	if page == nil || page.Get == nil || page.Post == nil || page.Get.Responses.Status(200) == nil || page.Post.Responses.Status(303) == nil {
		t.Fatalf("consent page operation=%+v", page)
	}
	if page.Post.RequestBody == nil || page.Post.RequestBody.Value.Content.Get("application/x-www-form-urlencoded") == nil {
		t.Fatal("consent POST must document a form-encoded body")
	}
}
