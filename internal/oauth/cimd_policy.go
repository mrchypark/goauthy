package oauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"github.com/mrchypark/goauthy/internal/cimd"
	"github.com/ory/fosite"
	"github.com/ory/fosite/handler/oauth2"
)

// CIMDPolicy limits URL-based public clients independently of DCR.
type CIMDPolicy struct {
	resources []string
	scopes    []string
}

func ParseCIMDPolicy(resources, scopes string, catalog []string) (CIMDPolicy, error) {
	list, err := parseAllowedResources(resources, catalog, "GOAUTHY_CIMD_ALLOWED_RESOURCES")
	if err != nil {
		return CIMDPolicy{}, err
	}
	values := strings.Fields(scopes)
	if scopes != "" && (len(values) == 0 || !sameEphemeralScopes(values, ephemeralScopes(values))) {
		return CIMDPolicy{}, errors.New("GOAUTHY_CIMD_ALLOWED_SCOPES must contain unique supported scopes")
	}
	return CIMDPolicy{resources: list, scopes: values}, nil
}

func (p CIMDPolicy) allowedScopes() []string {
	if len(p.scopes) == 0 {
		return []string{openidScope, "goauthy.read"}
	}
	return p.scopes
}

// Missing fields can inherit the operator's list. Explicit lists can only
// narrow it. In particular, an explicit empty resource list still denies all.
func (p CIMDPolicy) client(m cimd.Metadata) (fosite.Client, error) {
	scopes := p.allowedScopes()
	if len(m.Scopes) == 0 {
		m.Scopes = p.scopes
	}
	var effective []string
	for _, scope := range m.Scopes {
		if containsExact(scopes, scope) && (scope != "offline_access" || containsExact(m.GrantTypes, "refresh_token")) {
			effective = append(effective, scope)
		}
	}
	m.Scopes = effective
	inherit := !m.AllowedResourcesPresent && m.AllowedResources == nil
	if p.resources != nil {
		resources := []string{}
		for _, r := range p.resources {
			if inherit || containsExact(m.AllowedResources, r) {
				resources = append(resources, r)
			}
		}
		m.AllowedResources = resources
		m.AllowedResourcesPresent = true
	}
	record := ephemeralClientRecord{
		ID: m.ID, Name: m.Name, RedirectURIs: m.RedirectURIs, Scopes: m.Scopes,
		AllowedResources:            m.AllowedResources,
		AllowedResourcesPresent:     m.AllowedResourcesPresent || m.AllowedResources != nil,
		InheritedResources:          inherit && p.resources != nil,
		ApplicationType:             m.ApplicationType,
		TokenEndpointAuthMethod:     m.TokenEndpointAuthMethod,
		TokenEndpointAuthSigningAlg: m.TokenEndpointAuthSigningAlg,
		JWKSJSON:                    m.JWKSJSON,
	}
	return newEphemeralClientRecord(record)
}

// A grant can outlive the metadata cache. Use its immutable client snapshot
// only for the matching public client. Fosite still validates and consumes
// the grant. Never resolve a remote document at the token endpoint.
type cimdGrantKey struct{}
type cimdGrant struct {
	clientID string
	load     func() (fosite.Requester, error)
}

func (s *Server) withCIMDGrant(ctx context.Context, form url.Values) context.Context {
	if len(form["client_id"]) > 1 || len(form["client_assertion_type"]) > 1 || len(form["client_assertion"]) > 1 {
		return ctx
	}
	id, ok := exactlyOne(form, "client_id")
	if !ok && len(form["client_id"]) == 0 && form.Get("client_assertion_type") == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		id, ok = unverifiedAssertionSubject(form.Get("client_assertion"))
	}
	if !ok || s.store.cimd == nil || !cimdClientIDCandidate(id) {
		return ctx
	}
	g := cimdGrant{clientID: id}
	switch form.Get("grant_type") {
	case "authorization_code":
		code, ok := exactlyOne(form, "code")
		if !ok || s.authorizeCodes == nil {
			return ctx
		}
		signature := s.authorizeCodes.AuthorizeCodeSignature(ctx, code)
		g.load = func() (fosite.Requester, error) {
			return s.store.GetAuthorizeCodeSession(ctx, signature, &fosite.DefaultSession{})
		}
	case "refresh_token":
		token, ok := exactlyOne(form, "refresh_token")
		strategy, supported := s.accessTokens.(oauth2.RefreshTokenStrategy)
		if !ok || !supported {
			return ctx
		}
		signature := strategy.RefreshTokenSignature(ctx, token)
		g.load = func() (fosite.Requester, error) {
			return s.store.GetRefreshTokenSession(ctx, signature, &fosite.DefaultSession{})
		}
	default:
		return ctx
	}
	return context.WithValue(ctx, cimdGrantKey{}, g)
}

func unverifiedAssertionSubject(raw string) (string, bool) {
	if raw == "" || len(raw) > 16384 {
		return "", false
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[1] == "" {
		return "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Sub == "" {
		return "", false
	}
	return claims.Sub, true
}

func (g cimdGrant) client() (fosite.Client, error) {
	request, err := g.load()
	// Fosite handles reuse of inactive grants after authenticating the client.
	if err != nil && !errors.Is(err, fosite.ErrInactiveToken) && !errors.Is(err, fosite.ErrInvalidatedAuthorizeCode) {
		return nil, wrapOAuthBackendFailure(err)
	}
	if request == nil {
		return nil, fosite.ErrNotFound
	}
	client, ok := request.GetClient().(*ephemeralClient)
	if !ok || client.GetID() != g.clientID {
		return nil, fosite.ErrNotFound
	}
	return client, nil
}
