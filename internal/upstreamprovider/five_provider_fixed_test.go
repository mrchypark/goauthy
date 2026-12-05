package upstreamprovider

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestFixedProviderUserInfoRequests(t *testing.T) {
	for _, tc := range []struct {
		id, body, subject, email, method, query string
		headers                                 map[string]string
	}{
		{
			id: "trakt", body: `{"user":{"ids":{"uuid":"trakt-uuid"}}}`,
			subject: "trakt-uuid", method: http.MethodGet,
			headers: map[string]string{"Content-Type": "application/json", "trakt-api-key": "test-client", "trakt-api-version": "2"},
		},
		{
			id: "linear", body: `{"data":{"viewer":{"id":"linear-id","email":"linear@example.test","active":true}}}`,
			subject: "linear-id", email: "linear@example.test", method: http.MethodPost,
			query: `{"query":"query Me { viewer { id email active } }"}`,
		},
		{
			id: "monday", body: `{"data":{"me":{"id":9007199254740993,"email":"monday@example.test","enabled":true}}}`,
			subject: "9007199254740993", email: "monday@example.test", method: http.MethodPost,
			query: `{"query":"query { me { id email enabled }}"}`,
		},
		{
			id: "vk", body: `{"response":[{"id":9007199254740993,"first_name":"VK"}]}`,
			subject: "9007199254740993", method: http.MethodGet,
		},
	} {
		t.Run(tc.id, func(t *testing.T) {
			p := catalogPreset(t, tc.id)
			cfg := presetConfig(p)
			e := &OAuth2TokenExchanger{client: &http.Client{Transport: catalogTransport(func(r *http.Request) (*http.Response, error) {
				if r.Method != tc.method || r.URL.String() != cfg.UserInfoEndpoint {
					t.Fatalf("request = %s %s", r.Method, r.URL)
				}
				if got := r.Header.Get("Authorization"); got != "Bearer access-token" {
					t.Fatalf("authorization = %q", got)
				}
				for name, want := range tc.headers {
					if got := r.Header.Get(name); got != want {
						t.Fatalf("%s = %q, want %q", name, got, want)
					}
				}
				if tc.query != "" {
					if got := r.Header.Get("Content-Type"); got != "application/json" {
						t.Fatalf("content type = %q", got)
					}
					data, err := io.ReadAll(r.Body)
					if err != nil || string(data) != tc.query {
						t.Fatalf("query = %q, err = %v", data, err)
					}
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})}}
			result, err := e.exchangeOAuthUserInfo(context.Background(), "provider", cfg, "access-token")
			if err != nil || result.Subject == nil || result.Subject.Subject != tc.subject {
				t.Fatalf("result = %+v, err = %v", result, err)
			}
			if tc.email == "" {
				if result.OAuthProfile != nil {
					t.Fatalf("unexpected profile = %+v", result.OAuthProfile)
				}
			} else if result.OAuthProfile == nil || result.OAuthProfile.Email != tc.email {
				t.Fatalf("profile = %+v", result.OAuthProfile)
			}
		})
	}
}

func TestFixedProviderUserInfoRejections(t *testing.T) {
	for _, tc := range []struct{ id, body string }{
		{"trakt", `{"error":"revoked"}`},
		{"linear", `{"data":{"viewer":{"id":"linear-id","active":false}}}`},
		{"linear", `{"errors":[]}`},
		{"linear", `{"data":`},
		{"monday", `{"data":{"me":{"id":"7","enabled":false}}}`},
		{"monday", `{"data":{"me":{"id":"7","enabled":"true"}}}`},
		{"monday", `{"errors":[{"message":"denied"}]}`},
		{"vk", `{"error":{"error_code":15}}`},
		{"vk", `{"response":[{"id":0}]}`},
	} {
		t.Run(tc.id, func(t *testing.T) {
			p := catalogPreset(t, tc.id)
			if subject, _, err := parseOAuthUserInfo([]byte(tc.body), &p); err == nil {
				t.Fatalf("accepted %s as %q", tc.body, subject)
			}
		})
	}
}
