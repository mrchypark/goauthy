package main

import (
	"net/http"
	"path/filepath"
	"testing"

	"github.com/mrchypark/goauthy/examples/goid-orbit/orbit/product"
)

const orbitProductSessionCookie = orbit.SessionCookieName

func mountORBITProduct(t *testing.T, service *goidService, client *http.Client) {
	t.Helper()
	service.productDataFile = filepath.Join(t.TempDir(), ".orbit", "data.json")
	h, err := orbit.New(orbit.Config{Issuer: service.issuer, Origin: service.issuer, ClientID: "ORBIT", ClientSecret: "orbit-disposable-bootstrap-secret", HTTPClient: client, DataFile: service.productDataFile})
	if err != nil {
		t.Fatal(err)
	}
	service.mux.Handle("/app/", h)
}
