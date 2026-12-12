package apidocs

import (
	"net/http"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
)

func TestLoginCollectionPasskeyCatalogContract(t *testing.T) {
	doc := &openapi3.T{Paths: openapi3.NewPaths()}
	if err := addLoginCollectionOperations(doc); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"/auth/v1/user-tables/{collection}/webauthn", "/auth/user-tables/{collection}/webauthn"} {
		loginStart := doc.Paths.Value(prefix + "/login/start").Post
		if loginStart == nil || loginStart.RequestBody != nil || loginStart.Responses.Status(http.StatusOK) == nil {
			t.Fatalf("%s login start must use no body and return options", prefix)
		}
		for _, path := range []string{prefix + "/login/finish", prefix + "/register/finish"} {
			op := doc.Paths.Value(path).Post
			if op == nil || op.Parameters.GetByInAndName("header", "GoAuthy-WebAuthn-Ceremony") == nil {
				t.Fatalf("%s must require the ceremony header", path)
			}
		}
	}
	apiRegister := doc.Paths.Value("/auth/v1/user-tables/{collection}/webauthn/register/start").Post
	if apiRegister == nil || apiRegister.Security == nil || (*apiRegister.Security)[0]["loginCollectionToken"] == nil {
		t.Fatal("API passkey registration must require a user table bearer token")
	}
	finish := doc.Paths.Value("/auth/v1/user-tables/{collection}/webauthn/register/finish").Post
	if finish.RequestBody.Value.Content["application/json"].Schema.Value.Properties["name"] != nil {
		t.Fatal("passkey registration finish must not accept a name")
	}
	email := doc.Paths.Value("/auth/v1/user-tables/{collection}/email-otp/request").Post
	if email == nil || email.Responses.Status(http.StatusAccepted) == nil {
		t.Fatal("email code request must return 202")
	}
}
