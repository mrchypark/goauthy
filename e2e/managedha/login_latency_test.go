//go:build e2e

package managedha_e2e_test

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Opt in separately so timing runs never gate correctness CI.
func TestKiriLoginLatency(t *testing.T) {
	if os.Getenv("GOAUTHY_MEASURE_LOGIN") != "1" {
		t.Skip("local kiri measurement only")
	}
	if resolveKiriKubeContext() != "kiri" {
		t.Fatal("measurement requires local kiri context")
	}
	image := os.Getenv("GOAUTHY_E2E_GUARD_IMAGE")
	if !regexp.MustCompile(`^[a-z0-9./:_-]+@sha256:[a-f0-9]{64}$`).MatchString(image) {
		t.Fatal("set GOAUTHY_E2E_GUARD_IMAGE to a preloaded digest")
	}
	env := setupKiriCluster(t, image)
	// Keep startup contention separate from the first client secret check.
	if os.Getenv("GOAUTHY_MEASURE_SETTLED") == "1" {
		time.Sleep(20 * time.Second)
	}
	since := time.Now().UTC().Format(time.RFC3339)
	defer func() {
		pattern := regexp.MustCompile(`MANAGED_CONTROL_TIMING role=(\w+) outcome=(\w+) phase=(\w+) elapsed_us=(\d+)`)
		for _, pod := range env.podNames {
			logs := env.kubectlAllowFail("-n", env.namespace, "logs", pod, "-c", "goauthy", "--since-time="+since)
			for _, m := range pattern.FindAllStringSubmatch(logs, -1) {
				t.Logf("control_us %s %s %s %s", m[1], m[2], m[3], m[4])
			}
		}
	}()
	const redirect = "http://localhost:5555/callback"
	const clientID = "goauthy-dev"
	interaction := regexp.MustCompile(`name="interaction" value="([^"]+)"`)
	// Keep each fresh cluster below the 20-login limit. Rotate all three pods six times.
	for i := 0; i < 18; i++ {
		jar, _ := cookiejar.New(nil)
		c := http.Client{Jar: jar, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		start := time.Now()
		prev := start
		var times []int64
		call := func(path string, form url.Values, bearer string, want int) ([]byte, *url.URL) {
			t.Helper()
			base := fmt.Sprintf("http://127.0.0.1:%d", env.basePort+(i+len(times))%3)
			method := "GET"
			if form != nil {
				method = "POST"
			}
			req, err := http.NewRequest(method, base+path, strings.NewReader(form.Encode()))
			if err != nil {
				t.Fatal("request construction failed")
			}
			req.Host = fmt.Sprintf("127.0.0.1:%d", env.basePort)
			if form != nil {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			if path == "/auth/login" {
				req.Header.Set("Sec-Fetch-Site", "same-origin")
			}
			if path == "/oidc/token" {
				req.SetBasicAuth(clientID, "correct-horse-battery-staple")
			}
			if bearer != "" {
				req.Header.Set("Authorization", "Bearer "+bearer)
			}
			res, err := c.Do(req)
			if err != nil {
				t.Fatalf("sample %d stage %d transport error %T", i, len(times), err)
			}
			defer res.Body.Close()
			body, err := io.ReadAll(res.Body)
			if err != nil || res.StatusCode != want {
				t.Fatalf("sample %d stage %d status=%d", i, len(times), res.StatusCode)
			}
			now := time.Now()
			times = append(times, now.Sub(prev).Microseconds())
			prev = now
			loc, _ := res.Location()
			return body, loc
		}
		verifier := rand.Text() + rand.Text()
		hash := sha256.Sum256([]byte(verifier))
		state := rand.Text()
		q := url.Values{"response_type": {"code"}, "client_id": {clientID}, "redirect_uri": {redirect}, "scope": {"openid goauthy.read offline_access"}, "state": {state}, "nonce": {rand.Text()}, "code_challenge": {base64.RawURLEncoding.EncodeToString(hash[:])}, "code_challenge_method": {"S256"}}
		body, _ := call("/oidc/authorize?"+q.Encode(), nil, "", 200)
		m := interaction.FindSubmatch(body)
		if m == nil {
			t.Fatal("no interaction")
		}
		_, loc := call("/auth/login", url.Values{"interaction": {string(m[1])}, "username": {"admin"}, "password": {"correct-horse-browser-staple"}}, "", 303)
		if loc == nil || loc.Query().Get("state") != state || loc.Query().Get("code") == "" {
			t.Fatal("missing authorization code or mismatched state")
		}
		raw, _ := call("/oidc/token", url.Values{"grant_type": {"authorization_code"}, "code": {loc.Query().Get("code")}, "code_verifier": {verifier}, "redirect_uri": {redirect}}, "", 200)
		var token struct {
			Access string `json:"access_token"`
		}
		if json.Unmarshal(raw, &token) != nil || token.Access == "" {
			t.Fatal("missing token")
		}
		raw, _ = call("/oidc/userinfo", nil, token.Access, 200)
		var profile struct{ Sub string }
		if json.Unmarshal(raw, &profile) != nil || profile.Sub == "" {
			t.Fatal("missing subject")
		}
		t.Logf("login_us %d %d %d %d %d %d", i, times[0], times[1], times[2], times[3], prev.Sub(start).Microseconds())
	}
}
