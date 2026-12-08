package oauth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestAuthorizationResponseWriterAddsRFC9207Issuer(t *testing.T) {
	server := &Server{oidc: &OIDCConfig{Issuer: "https://id.example.com"}}
	for _, location := range []string{
		"https://client.example/callback?code=abc&state=xyz",
		"https://client.example/callback?error=access_denied&state=xyz",
	} {
		recorder := httptest.NewRecorder()
		writer := server.AuthorizationResponseWriter(recorder)
		writer.Header().Set("Location", location)
		writer.WriteHeader(http.StatusSeeOther)
		parsed, err := url.Parse(recorder.Header().Get("Location"))
		if err != nil {
			t.Fatalf("parse %q: %v", location, err)
		}
		if got := parsed.Query().Get("iss"); got != "https://id.example.com" {
			t.Fatalf("iss=%q for %q", got, location)
		}
	}
}

func TestAuthorizationResponseWriterLeavesUnrelatedRedirectsAlone(t *testing.T) {
	server := &Server{oidc: &OIDCConfig{Issuer: "https://id.example.com"}}
	for _, location := range []string{
		"https://client.example/login",
		"/oidc/device/verify",
	} {
		recorder := httptest.NewRecorder()
		writer := server.AuthorizationResponseWriter(recorder)
		writer.Header().Set("Location", location)
		writer.WriteHeader(http.StatusSeeOther)
		if got := recorder.Header().Get("Location"); got != location {
			t.Fatalf("location=%q, want %q", got, location)
		}
	}
}

func TestAuthorizationResponseWriterOverwritesExistingIssuer(t *testing.T) {
	server := &Server{oidc: &OIDCConfig{Issuer: "https://id.example.com"}}
	recorder := httptest.NewRecorder()
	writer := server.AuthorizationResponseWriter(recorder)
	writer.Header().Set("Location", "https://client.example/callback?code=abc&iss=https%3A%2F%2Fother.example.com")
	writer.WriteHeader(http.StatusSeeOther)
	parsed, err := url.Parse(recorder.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if got := parsed.Query().Get("iss"); got != "https://id.example.com" {
		t.Fatalf("iss=%q", got)
	}
}
