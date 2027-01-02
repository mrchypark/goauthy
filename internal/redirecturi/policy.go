// Package redirecturi contains the shared narrow RFC 8252 loopback policy.
package redirecturi

import (
	"net/url"
	"strconv"
	"strings"
)

type Policy struct{ AllowLoopback bool }

// Matches permits exact registered redirects for every client. Different
// loopback ports are permitted only for opt-in public dynamic clients.
func (p Policy) Matches(registered []string, requested string, publicDynamic bool) bool {
	if strings.Contains(requested, "#") {
		return false
	}
	for _, candidate := range registered {
		if strings.Contains(candidate, "#") {
			continue
		}
		if candidate == requested || p.AllowLoopback && publicDynamic && loopbackRedirectMatches(candidate, requested) {
			return true
		}
	}
	return false
}

// IsLoopbackTemplate accepts the RFC 8252 loopback registration subset:
// canonical HTTP literal loopback URI (localhost, 127.0.0.1, or ::1),
// optional valid port, and no query or fragment.
func IsLoopbackTemplate(raw string) bool {
	parsed, ok := parseLoopbackRedirect(raw, false)
	return ok && parsed.query == "" && !parsed.forceQuery
}

// IsPortlessLoopbackTemplate reports whether raw is a valid loopback template
// whose port is intentionally left for the native client to choose.
func IsPortlessLoopbackTemplate(raw string) bool {
	parsed, ok := parseLoopbackRedirect(raw, false)
	return ok && !parsed.explicitPort && parsed.query == "" && !parsed.forceQuery
}

// NeedsLocalhostRedirectBridge reports whether requested is a valid
// http://localhost:<port>/... URI that matched a registered template via
// port-agnostic loopback matching rather than exact equality.
func NeedsLocalhostRedirectBridge(registered []string, requested string) bool {
	right, ok := parseLoopbackRedirect(requested, true)
	if !ok || right.host != "localhost" {
		return false
	}
	for _, candidate := range registered {
		if candidate == requested {
			return false
		}
	}
	for _, candidate := range registered {
		if loopbackRedirectMatches(candidate, requested) {
			return true
		}
	}
	return false
}

func loopbackRedirectMatches(registered, requested string) bool {
	left, ok := parseLoopbackRedirect(registered, false)
	if !ok {
		return false
	}
	right, ok := parseLoopbackRedirect(requested, true)
	return ok && left.host == right.host && left.path == right.path && left.query == right.query && left.forceQuery == right.forceQuery
}

type loopbackRedirect struct {
	host, path, query string
	forceQuery        bool
	explicitPort      bool
}

func parseLoopbackRedirect(raw string, requirePort bool) (loopbackRedirect, bool) {
	// url.Parse drops an empty fragment and lowercases the scheme; require
	// canonical lowercase "http://" and reject any raw fragment.
	if !strings.HasPrefix(raw, "http://") || strings.Contains(raw, "#") {
		return loopbackRedirect{}, false
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Opaque != "" || u.Scheme != "http" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return loopbackRedirect{}, false
	}
	hostname := u.Hostname()
	if hostname != "localhost" && hostname != "127.0.0.1" && hostname != "::1" {
		return loopbackRedirect{}, false
	}
	port := u.Port()
	explicitPort := port != "" || strings.HasSuffix(u.Host, ":")
	if port != "" {
		if port[0] == '0' {
			return loopbackRedirect{}, false
		}
		value, err := strconv.ParseUint(port, 10, 16)
		if err != nil || value == 0 {
			return loopbackRedirect{}, false
		}
	} else if explicitPort || requirePort {
		return loopbackRedirect{}, false
	}
	canonicalHost := hostname
	if hostname == "::1" {
		canonicalHost = "[::1]"
	}
	if port != "" {
		canonicalHost += ":" + port
	}
	if u.Host != canonicalHost {
		return loopbackRedirect{}, false
	}
	return loopbackRedirect{host: hostname, path: u.EscapedPath(), query: u.RawQuery, forceQuery: u.ForceQuery, explicitPort: explicitPort}, true
}
