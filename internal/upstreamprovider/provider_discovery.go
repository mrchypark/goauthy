package upstreamprovider

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/mrchypark/goauthy/internal/apikey"
)

type providerMetadata struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	JWKS                  string   `json:"jwks_uri"`
	ChallengeMethods      []string `json:"code_challenge_methods_supported"`
	AuthMethods           []string `json:"token_endpoint_auth_methods_supported"`
}

func (h *RegistryHandler) GetProviderCatalog(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.authorize(w, r, apikey.Read); !ok {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(providerCatalogJSON)
}

func (h *RegistryHandler) LookupProvider(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.authorize(w, r, apikey.Read); !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var input struct {
		Issuer string `json:"issuer"`
	}
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&input); err != nil {
		http.Error(w, "Invalid issuer", http.StatusBadRequest)
		return
	}
	if _, err := d.Token(); err != io.EOF {
		http.Error(w, "Invalid issuer", http.StatusBadRequest)
		return
	}
	metadata, err := discoverProvider(r.Context(), strings.TrimSpace(input.Issuer), defaultTokenExchangeClient())
	if err != nil {
		http.Error(w, "Cannot load matching public HTTPS OIDC metadata", http.StatusBadRequest)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	pkce, basic, post := false, len(metadata.AuthMethods) == 0, false
	for _, method := range metadata.ChallengeMethods {
		pkce = pkce || method == "S256"
	}
	for _, method := range metadata.AuthMethods {
		basic = basic || method == "client_secret_basic"
		post = post || method == "client_secret_post"
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer": metadata.Issuer, "authorization_endpoint": metadata.AuthorizationEndpoint,
		"token_endpoint": metadata.TokenEndpoint, "userinfo_endpoint": metadata.UserinfoEndpoint,
		"jwks_endpoint": metadata.JWKS,
		"use_pkce":      pkce, "client_secret_basic": basic, "client_secret_post": !basic && post,
	})
}

func discoverProvider(ctx context.Context, issuer string, client *http.Client) (providerMetadata, error) {
	var metadata providerMetadata
	if err := validateURL(issuer, true); err != nil {
		return metadata, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return metadata, err
	}
	req.Header.Set("Accept", "application/json")
	// Redirects must not change the authority whose metadata the admin requested.
	bounded := *client
	bounded.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	bounded.Timeout = upstreamTokenExchangeTimeout
	resp, err := bounded.Do(req)
	if err != nil {
		return metadata, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return metadata, errors.New("OIDC metadata unavailable")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, userinfoMaxBytes+1))
	if err != nil || len(body) > userinfoMaxBytes {
		return metadata, errors.New("invalid OIDC metadata size")
	}
	if err := strictProviderJSON(body, &metadata); err != nil {
		return metadata, err
	}
	if metadata.Issuer != issuer {
		return metadata, errors.New("OIDC metadata issuer mismatch")
	}
	if len(metadata.AuthMethods) > 0 {
		supported := false
		for _, method := range metadata.AuthMethods {
			supported = supported || method == "client_secret_basic" || method == "client_secret_post"
		}
		if !supported {
			return metadata, errors.New("unsupported OIDC token client authentication")
		}
	}
	for _, endpoint := range []string{metadata.AuthorizationEndpoint, metadata.TokenEndpoint, metadata.UserinfoEndpoint, metadata.JWKS} {
		if err := validateURL(endpoint, false); err != nil {
			return metadata, err
		}
	}
	return metadata, nil
}
