package oauth

import (
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"

	"github.com/mrchypark/goauthy/internal/dcr"
	"github.com/ory/fosite"
)

// DCRTablePolicy is server-controlled. No registration metadata selects a table.
type DCRTablePolicy struct {
	fallback  string
	resources map[string]string
}

func ParseDCRTablePolicy(fallback, raw string, allowed []string) (DCRTablePolicy, error) {
	p := DCRTablePolicy{fallback: fallback}
	invalid := errors.New("invalid GOAUTHY_DCR_USER_TABLE_ID or GOAUTHY_DCR_RESOURCE_USER_TABLES")
	if fallback != "" && !serviceTableID.MatchString(fallback) {
		return DCRTablePolicy{}, invalid
	}
	if raw == "" {
		return p, nil
	}
	p.resources = make(map[string]string)
	dec := json.NewDecoder(strings.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return DCRTablePolicy{}, invalid
	}
	for dec.More() {
		tok, err := dec.Token()
		r, ok := tok.(string)
		var id string
		if err != nil || !ok || !validResourceURL(r) || !containsExact(allowed, r) || p.resources[r] != "" || dec.Decode(&id) != nil || !serviceTableID.MatchString(id) {
			return DCRTablePolicy{}, invalid
		}
		p.resources[r] = id
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || dec.Decode(new(any)) != io.EOF || len(p.resources) == 0 {
		return DCRTablePolicy{}, invalid
	}
	return p, nil
}

func (p DCRTablePolicy) resolve(resources []string) string {
	if len(resources) > 1 {
		return ""
	}
	if len(resources) == 1 {
		if table := p.resources[resources[0]]; table != "" {
			return table
		}
	}
	if p.fallback == "" && len(p.resources) == 0 {
		return AdminUserTableID
	}
	return p.fallback
}

func (s *Server) authorizationTable(r fosite.AuthorizeRequester) string {
	if s.oidc != nil && dcr.IsRegisteredClient(r.GetClient()) {
		return s.oidc.DCRTables.resolve(r.GetRequestedAudience())
	}
	return clientUserTable(r.GetClient())
}

// ParseDynamicClientResources builds the validation catalog for DCR and CIMD.
// Never pass the extended list to the bootstrap client or its Connections pin.
func ParseDynamicClientResources(raw string, bootstrap []string) ([]string, error) {
	if raw == "" {
		return bootstrap, nil
	}
	var extra []string
	if err := json.Unmarshal([]byte(raw), &extra); err != nil || extra == nil {
		return nil, errors.New("GOAUTHY_DYNAMIC_CLIENT_RESOURCES must be a JSON array of additional HTTPS resource URLs")
	}
	catalog := append(append([]string(nil), bootstrap...), extra...)
	if _, err := resourceAllowList(catalog); err != nil {
		return nil, errors.New("GOAUTHY_DYNAMIC_CLIENT_RESOURCES and GOAUTHY_BOOTSTRAP_ALLOWED_RESOURCES must contain unique HTTPS resource URLs")
	}
	return catalog, nil
}

// ParseDCRAllowedResources distinguishes an unset policy (preserve the
// resource mappings used by v0.8.18) from an explicit empty allowlist.
func ParseDCRAllowedResources(raw string, allowed []string) ([]string, error) {
	return parseAllowedResources(raw, allowed, "GOAUTHY_DCR_ALLOWED_RESOURCES")
}

func parseAllowedResources(raw string, allowed []string, name string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	invalid := errors.New(name + " must be a JSON array of unique HTTPS URLs in GOAUTHY_BOOTSTRAP_ALLOWED_RESOURCES or GOAUTHY_DYNAMIC_CLIENT_RESOURCES")
	var resources []string
	if err := json.Unmarshal([]byte(raw), &resources); err != nil || resources == nil {
		return nil, invalid
	}
	for i, r := range resources {
		if !validResourceURL(r) || !containsExact(allowed, r) || containsExact(resources[:i], r) {
			return nil, invalid
		}
	}
	return resources, nil
}

func (c *OIDCConfig) dcrBrowserResources() []string {
	if c.DCRAllowedResources != nil {
		return c.DCRAllowedResources
	}

	var out []string
	for r := range c.DCRTables.resources {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

func (c *OIDCConfig) dcrResourceAllowed(resource string) bool {
	if c.DCRAllowedResources != nil {
		return containsExact(c.DCRAllowedResources, resource)
	}
	return c.DCRTables.resources[resource] != ""
}
