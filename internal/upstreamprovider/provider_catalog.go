package upstreamprovider

import (
	_ "embed"
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	strictjson "github.com/go-json-experiment/json"
)

// ProviderPreset contains defaults, not deployment credentials or qualification.
// OAuth mappings apply only when all four configured endpoints match a preset.
type ProviderPreset struct {
	ID                    string            `json:"id"`
	Name                  string            `json:"name"`
	Typ                   AuthProviderType  `json:"typ"`
	Issuer                string            `json:"issuer"`
	AuthorizationEndpoint string            `json:"authorization_endpoint"`
	TokenEndpoint         string            `json:"token_endpoint"`
	UserinfoEndpoint      string            `json:"userinfo_endpoint"`
	JWKS                  *string           `json:"jwks_endpoint"`
	Scope                 string            `json:"scope"`
	UsePKCE               bool              `json:"use_pkce"`
	ClientSecretBasic     bool              `json:"client_secret_basic"`
	ClientSecretPost      bool              `json:"client_secret_post"`
	Discovery             bool              `json:"discovery"`
	Instance              bool              `json:"instance,omitempty"`
	PublicClient          bool              `json:"public_client,omitempty"`
	Note                  string            `json:"note"`
	Supported             bool              `json:"supported"`
	SubjectPath           string            `json:"subject_path,omitempty"`
	NumericSubject        bool              `json:"numeric_subject,omitempty"`
	EmailPath             string            `json:"email_path,omitempty"`
	EmailVerifiedPath     string            `json:"email_verified_path,omitempty"`
	Headers               map[string]string `json:"headers,omitempty"`
}

//go:embed provider_catalog.json
var providerCatalogJSON []byte

var providerCatalog = func() []ProviderPreset {
	var presets []ProviderPreset
	if err := json.Unmarshal(providerCatalogJSON, &presets); err != nil {
		panic("invalid embedded login provider catalog: " + err.Error())
	}
	return presets
}()

func strictProviderJSON(body []byte, target any) error {
	return strictjson.Unmarshal(body, target)
}

// DisplayPresetID selects artwork from the configured authority, never from an
// administrator's display name. It does not select an identity parsing contract.
func DisplayPresetID(cfg Config) string {
	for _, p := range providerCatalog {
		if !p.Supported || p.Discovery {
			continue
		}
		if p.Instance {
			if p.ID == "mailcow" && mailcowAuthority(cfg) {
				return p.ID
			}
			continue
		}
		if p.Issuer == cfg.Issuer && p.AuthorizationEndpoint == cfg.AuthorizationEndpoint &&
			p.TokenEndpoint == cfg.TokenEndpoint && p.UserinfoEndpoint == cfg.UserInfoEndpoint {
			return p.ID
		}
	}
	return ""
}

func oauthPreset(cfg Config) *ProviderPreset {
	if cfg.NormalizedKind() != ProviderKindOAuthUserInfo {
		return nil
	}
	for i := range providerCatalog {
		p := &providerCatalog[i]
		if p.Supported && p.Instance && p.ID == "mailcow" && mailcowAuthority(cfg) {
			return p
		}
		if p.Supported && p.Typ == AuthProviderTypeOAuthUserInfo && !p.Discovery && !p.Instance &&
			p.Issuer == cfg.Issuer && p.AuthorizationEndpoint == cfg.AuthorizationEndpoint &&
			p.TokenEndpoint == cfg.TokenEndpoint && p.UserinfoEndpoint == cfg.UserInfoEndpoint {
			return p
		}
	}
	return nil
}

// mailcow instances use one canonical HTTPS origin. Matching all endpoints
// prevents a mixed authority from selecting the mailcow subject contract.
func mailcowAuthority(cfg Config) bool {
	u, err := url.Parse(cfg.Issuer)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil &&
		u.Path == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" &&
		cfg.Issuer == u.String() &&
		cfg.AuthorizationEndpoint == cfg.Issuer+"/oauth/authorize" &&
		cfg.TokenEndpoint == cfg.Issuer+"/oauth/token" &&
		cfg.UserInfoEndpoint == cfg.Issuer+"/oauth/profile"
}

// Runtime versions tag the subject contract only for newly created catalog
// connections. Existing generic connections must keep their original sub parser.
func catalogProfile(cfg Config) *ProviderPreset {
	preset := oauthPreset(cfg)
	if preset == nil || !strings.HasPrefix(cfg.RuntimeVersion, "profile-v1/"+preset.ID+"/") {
		return nil
	}
	return preset
}

func providerRuntimeVersion(req ProviderRequest) (string, error) {
	version, err := generateRuntimeVersion()
	if err != nil {
		return "", err
	}
	cfg := Config{Kind: ProviderKind(req.Typ), Issuer: req.Issuer, AuthorizationEndpoint: req.AuthorizationEndpoint,
		TokenEndpoint: req.TokenEndpoint, UserInfoEndpoint: req.UserinfoEndpoint}
	if preset := oauthPreset(cfg); preset != nil {
		return "profile-v1/" + preset.ID + "/" + version, nil
	}
	return version, nil
}

func validateCatalogProviderRequest(req ProviderRequest) error {
	if !req.Enabled || req.Typ != AuthProviderTypeOAuthUserInfo {
		return nil
	}
	cfg := Config{Kind: ProviderKindOAuthUserInfo, Issuer: req.Issuer, AuthorizationEndpoint: req.AuthorizationEndpoint,
		TokenEndpoint: req.TokenEndpoint, UserInfoEndpoint: req.UserinfoEndpoint}
	preset := oauthPreset(cfg)
	if preset == nil {
		return nil
	}
	if preset.PublicClient {
		if !req.UsePKCE || req.ClientSecretBasic || req.ClientSecretPost {
			return errors.New("This OAuth provider requires PKCE without client secret authentication")
		}
	} else if req.ClientSecret == nil || *req.ClientSecret == "" || !(req.ClientSecretBasic || req.ClientSecretPost) {
		return errors.New("This OAuth provider requires a client secret and a token authentication method")
	}
	if req.AutoLink || req.AdminClaimPath != nil || req.AdminClaimValue != nil || req.MFAClaimPath != nil || req.MFAClaimValue != nil || req.JWKS != nil {
		return errors.New("OAuth profiles cannot auto-link emails or provide signed administrator or MFA claims")
	}
	return nil
}
