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

func (p DCRTablePolicy) browserResources() []string {
	var out []string
	for r := range p.resources {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}
