package saas

import (
	"errors"
	"fmt"
	"testing"
)

func TestAPIKeyConnectorDeliveryOnlySupportsCustomHeaderAndBasicPrefix(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		cfg        APIKeyConnectorConfig
		wantHeader string
		wantPrefix string
	}{
		{
			name:       "basic auth",
			cfg:        APIKeyConnectorConfig{ID: "jira-basic", Header: "authorization", Prefix: "Basic "},
			wantHeader: "Authorization",
			wantPrefix: "Basic ",
		},
		{
			name:       "custom header",
			cfg:        APIKeyConnectorConfig{ID: "custom-hdr", Header: "x-api-token", Prefix: ""},
			wantHeader: "X-Api-Token",
			wantPrefix: "",
		},
		{
			name:       "x-api-key canonical preserved",
			cfg:        APIKeyConnectorConfig{ID: "x-key", Header: "x-api-key", Prefix: ""},
			wantHeader: "X-API-Key",
			wantPrefix: "",
		},
	}
	for _, tc := range cases {
		c, err := NewAPIKeyConnector(tc.cfg)
		if err != nil {
			t.Fatalf("%s: NewAPIKeyConnector failed: %v", tc.name, err)
		}
		if c.SupportsProxy() {
			t.Fatalf("%s: delivery-only connector must not support proxy", tc.name)
		}
		info := c.Info()
		if info.Header != tc.wantHeader || info.Prefix != tc.wantPrefix || len(info.Operations) != 0 || c.Digest() == "" {
			t.Fatalf("%s: unexpected info=%+v digest=%q", tc.name, info, c.Digest())
		}
	}
}

func TestAPIKeyConnectorDeliveryOnlyRejectsForbiddenHeadersAndPrefixes(t *testing.T) {
	t.Parallel()
	badHeaders := []string{"", "Host", "Content-Type", "Cookie", "Origin", "X-Forwarded-For", "Bad Header", "X-Key\r\n"}
	for _, h := range badHeaders {
		if _, err := NewAPIKeyConnector(APIKeyConnectorConfig{ID: "bad-hdr", Header: h}); !errors.Is(err, ErrAPIKeyConnectorConfig) {
			t.Fatalf("header %q unexpectedly accepted: %v", h, err)
		}
	}
	badPrefixes := []string{" ", " Bearer ", "Bad\r\n", "Bad\t", "0123456789012345678901234567890123"}
	for _, p := range badPrefixes {
		if _, err := NewAPIKeyConnector(APIKeyConnectorConfig{ID: "bad-pfx", Header: "Authorization", Prefix: p}); !errors.Is(err, ErrAPIKeyConnectorConfig) {
			t.Fatalf("prefix %q unexpectedly accepted: %v", p, err)
		}
	}
}

func TestProviderStoreAllowsMoreThan32DeliveryProviders(t *testing.T) {
	t.Parallel()
	ctx, credentials, db, _ := credentialStoreFixture(t)
	store, err := NewProviderStore(db, credentials.keys)
	if err != nil {
		t.Fatal(err)
	}
	allow := credentialAuthority()
	for i := range 35 {
		id := fmt.Sprintf("delivery-%03d", i)
		_, err := store.Create(ctx, ProviderInput{
			ID:      id,
			Name:    fmt.Sprintf("Delivery %d", i),
			Kind:    "api_key",
			Enabled: true,
			Connector: &APIKeyConnectorConfig{
				ID:     id,
				Header: "X-Api-Token",
				Prefix: "",
			},
		}, allow)
		if err != nil {
			t.Fatalf("create provider %d: %v", i, err)
		}
	}
	list, err := store.List(ctx, allow)
	if err != nil || len(list) != 35 {
		t.Fatalf("list len=%d err=%v, want 35", len(list), err)
	}
}
