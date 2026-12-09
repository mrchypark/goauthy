package ldapdir

import (
	"errors"
	"strings"
)

type rdn struct{ key, value string }

func parseDN(dn string) ([]rdn, error) {
	dn = strings.TrimSpace(dn)
	if dn == "" {
		return nil, nil
	}
	var out []rdn
	key, value := strings.Builder{}, strings.Builder{}
	inValue := false
	for i := 0; i < len(dn); i++ {
		c := dn[i]
		switch {
		case c == '\\' && inValue:
			if i+1 >= len(dn) {
				return nil, errors.New("invalid DN escape")
			}
			i++
			if isHex(dn[i]) && i+1 < len(dn) && isHex(dn[i+1]) {
				value.WriteByte(fromHex(dn[i])<<4 | fromHex(dn[i+1]))
				i++
			} else {
				value.WriteByte(dn[i])
			}
		case c == '=' && !inValue:
			inValue = true
		case c == ',' && inValue:
			out = append(out, rdn{key: strings.ToLower(strings.TrimSpace(key.String())), value: strings.TrimSpace(value.String())})
			key.Reset()
			value.Reset()
			inValue = false
		case c == '+' && inValue:
			return nil, errors.New("multi-valued RDN unsupported")
		case inValue:
			value.WriteByte(c)
		default:
			key.WriteByte(c)
		}
	}
	if !inValue {
		return nil, errors.New("invalid DN")
	}
	entry := rdn{key: strings.ToLower(strings.TrimSpace(key.String())), value: strings.TrimSpace(value.String())}
	if entry.key == "" || entry.value == "" {
		return nil, errors.New("invalid DN component")
	}
	return append(out, entry), nil
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func fromHex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

func normalizedDN(dn string) string {
	parts, err := parseDN(dn)
	if err != nil {
		return ""
	}
	b := strings.Builder{}
	for i, part := range parts {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(part.key)
		b.WriteByte('=')
		b.WriteString(strings.ToLower(part.value))
	}
	return b.String()
}

func escapeRDN(value string) string {
	var b strings.Builder
	for i, c := range value {
		edge := (i == 0 && (c == ' ' || c == '#')) || (i == len(value)-1 && c == ' ')
		if edge || strings.ContainsRune(",+\"\\<>;=", c) {
			b.WriteByte('\\')
		}
		b.WriteRune(c)
	}
	return b.String()
}

func (s *Server) clientDN(clientID string) string {
	return "cn=" + escapeRDN(clientID) + ",ou=clients," + s.baseDN
}

func (s *Server) userDN(uid, clientID string) string {
	return "uid=" + escapeRDN(uid) + ",ou=people," + s.clientDN(clientID)
}

func (s *Server) groupDN(name, clientID string) string {
	return "cn=" + escapeRDN(name) + ",ou=groups," + s.clientDN(clientID)
}

// splitClientPath returns the client ID and kind ("client", "people", "groups", "user", "group") for a DN below baseDN.
func (s *Server) splitClientPath(dn string) (clientID, kind, name string, ok bool) {
	base, err := parseDN(s.baseDN)
	if err != nil {
		return "", "", "", false
	}
	parts, err := parseDN(dn)
	if err != nil || len(parts) < len(base) {
		return "", "", "", false
	}
	for i := 1; i <= len(base); i++ {
		if parts[len(parts)-i].key != base[len(base)-i].key || !strings.EqualFold(parts[len(parts)-i].value, base[len(base)-i].value) {
			return "", "", "", false
		}
	}
	rel := parts[:len(parts)-len(base)]
	if len(rel) == 0 {
		return "", "root", "", true
	}
	if len(rel) == 2 && rel[0].key == "cn" && rel[1].key == "ou" && strings.EqualFold(rel[1].value, "clients") {
		return rel[0].value, "client", "", true
	}
	if len(rel) == 3 && rel[0].key == "ou" && rel[1].key == "cn" && rel[2].key == "ou" && strings.EqualFold(rel[2].value, "clients") {
		switch strings.ToLower(rel[0].value) {
		case "people":
			return rel[1].value, "people", "", true
		case "groups":
			return rel[1].value, "groups", "", true
		}
		return "", "", "", false
	}
	if len(rel) == 4 && rel[2].key == "ou" && rel[3].key == "ou" && strings.EqualFold(rel[2].value, "people") && strings.EqualFold(rel[3].value, "clients") && (rel[0].key == "uid" || rel[0].key == "cn") {
		return rel[1].value, "user", rel[0].value, true
	}
	if len(rel) == 4 && rel[2].key == "ou" && rel[3].key == "ou" && strings.EqualFold(rel[2].value, "groups") && strings.EqualFold(rel[3].value, "clients") && rel[0].key == "cn" {
		return rel[1].value, "group", rel[0].value, true
	}
	return "", "", "", false
}
