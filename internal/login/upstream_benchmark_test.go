package login

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/mrchypark/goauthy/internal/browser"
)

// Measure completion after upstream verification, excluding provider network I/O.
func BenchmarkUpstreamCompletion(b *testing.B) {
	h := testHandler(b)
	binding := &browser.UpstreamSessionBinding{Issuer: "https://provider.example", ClientID: "test-client", Subject: "external-user", SessionID: "test-session"}
	for b.Loop() {
		b.StopTimer()
		init, _, digest := externalAuthorization(b, h)
		response := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/upstream/callback", nil)
		b.StartTimer()
		h.CompleteUpstreamAuthentication(response, req, init.Value, digest, "user-1", binding)
		b.StopTimer()
		target, err := url.Parse(response.Header().Get("Location"))
		if err != nil || response.Code != http.StatusSeeOther || target.Query().Get("code") == "" {
			b.Fatalf("upstream completion failed: status=%d", response.Code)
		}
		b.StartTimer()
	}
}
