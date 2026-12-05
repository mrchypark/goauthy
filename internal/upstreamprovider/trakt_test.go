package upstreamprovider

import "testing"

func TestTraktRequiresPublicPKCE(t *testing.T) {
	preset := catalogPreset(t, "trakt")
	cfg := presetConfig(preset)
	e, err := NewOAuth2TokenExchanger(map[string]Config{testPID: cfg}, nil, nil)
	if err != nil {
		t.Fatalf("public PKCE provider required secret: %v", err)
	}
	if _, err := e.ExchangeCode(t.Context(), testPID, "https://local.example/callback", "code", ""); err == nil {
		t.Fatal("public PKCE exchange accepted missing verifier")
	}
	req := ProviderRequest{Enabled: true, Typ: preset.Typ, Issuer: cfg.Issuer,
		AuthorizationEndpoint: cfg.AuthorizationEndpoint, TokenEndpoint: cfg.TokenEndpoint,
		UserinfoEndpoint: cfg.UserInfoEndpoint, UsePKCE: true}
	if err := validateCatalogProviderRequest(req); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"pkce", "basic", "post"} {
		changed := cloneConfig(cfg)
		request := req
		value := true
		switch field {
		case "pkce":
			value = false
			changed.Protocol.UsePKCE = &value
			request.UsePKCE = false
		case "basic":
			changed.Protocol.ClientSecretBasic = &value
			request.ClientSecretBasic = true
		case "post":
			changed.Protocol.ClientSecretPost = &value
			request.ClientSecretPost = true
		}
		if changed.Validate() == nil || validateCatalogProviderRequest(request) == nil {
			t.Fatalf("invalid public client protocol accepted: %s", field)
		}
	}
}
