// Package ldapdir exposes a read-only LDAP directory over the GoAuthy
// identity and RBAC stores. Applications bind with a client credential or a
// user password and search the same fixed client subtree layout Rauthy uses.
package ldapdir

import (
	"context"
	"errors"
	"io"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/rbac"
	ldap "github.com/vjeantet/goldap/message"
	"github.com/vjeantet/ldapserver"
)

// ldapserver shares its logger across all listeners. Disable request
// logging before any server goroutine can read it.
func init() {
	ldapserver.Logger = log.New(io.Discard, "", 0)
}

const pamRole = "goauthy_pam"

type IdentityStore interface {
	Authenticate(context.Context, string, []byte) (identity.Authentication, error)
	UserBySubject(context.Context, string) (identity.User, error)
	AccountProfileBySubject(context.Context, string) (identity.AccountProfile, error)
}

type RBACStore interface {
	ResolvePrincipal(context.Context, string) (rbac.Principal, error)
}

type ClientAuthenticator interface {
	AuthenticateClientSecret(context.Context, string, string) error
	ClientGroupPrefix(context.Context, string) (string, bool, error)
}

type DirectoryIDs interface {
	Subjects(context.Context, int) ([]string, error)
	EnsureUserID(context.Context, string) (int64, int64, error)
	EnsureGroupID(context.Context, string) (int64, error)
}

type Config struct {
	BaseDN     string
	MaxResults int
	Now        func() time.Time
}

type Server struct {
	baseDN     string
	identity   IdentityStore
	rbac       RBACStore
	clients    ClientAuthenticator
	ids        DirectoryIDs
	maxResults int
	now        func() time.Time
}

func New(cfg Config, identityStore IdentityStore, rbacStore RBACStore, clients ClientAuthenticator, ids DirectoryIDs) (*Server, error) {
	base := normalizedDN(cfg.BaseDN)
	if base == "" {
		return nil, errors.New("invalid LDAP base DN")
	}
	if identityStore == nil || rbacStore == nil || clients == nil || ids == nil {
		return nil, errors.New("LDAP directory stores are required")
	}
	if cfg.MaxResults <= 0 {
		cfg.MaxResults = 200
	}
	if cfg.MaxResults > 1000 {
		cfg.MaxResults = 1000
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Server{baseDN: base, identity: identityStore, rbac: rbacStore, clients: clients, ids: ids, maxResults: cfg.MaxResults, now: cfg.Now}, nil
}

type bindState struct {
	clientID string
	subject  string
	service  bool
	prefix   string
}

// Handler returns the router used by ldapserver.Server.
func (s *Server) Handler() ldapserver.Handler {
	mux := ldapserver.NewRouteMux()
	mux.Bind(s.handleBind)
	mux.Search(s.handleSearch)
	mux.NotFound(func(w ldapserver.ResponseWriter, m *ldapserver.Message) {
		res := ldapserver.NewResponse(ldapserver.LDAPResultUnwillingToPerform)
		res.SetDiagnosticMessage("read-only directory")
		w.Write(res)
	})
	return mux
}

func (s *Server) handleBind(w ldapserver.ResponseWriter, m *ldapserver.Message) {
	req := m.GetBindRequest()
	if req.AuthenticationChoice() != "simple" {
		w.Write(ldapserver.NewBindResponse(ldapserver.LDAPResultAuthMethodNotSupported))
		return
	}
	password := string(req.AuthenticationSimple())
	if password == "" {
		w.Write(ldapserver.NewBindResponse(ldapserver.LDAPResultInvalidCredentials))
		return
	}
	parts, err := parseDN(string(req.Name()))
	if err != nil {
		w.Write(ldapserver.NewBindResponse(ldapserver.LDAPResultInvalidCredentials))
		return
	}
	state, ok := s.stateFromBindDN(context.Background(), parts, password)
	if !ok {
		w.Write(ldapserver.NewBindResponse(ldapserver.LDAPResultInvalidCredentials))
		return
	}
	m.Client.SetData(state)
	w.Write(ldapserver.NewBindResponse(ldapserver.LDAPResultSuccess))
}

func (s *Server) stateFromBindDN(ctx context.Context, parts []rdn, password string) (bindState, bool) {
	base, err := parseDN(s.baseDN)
	if err != nil || len(parts) < len(base)+2 {
		return bindState{}, false
	}
	for i := 1; i <= len(base); i++ {
		if parts[len(parts)-i].key != base[len(base)-i].key || !strings.EqualFold(parts[len(parts)-i].value, base[len(base)-i].value) {
			return bindState{}, false
		}
	}
	rel := parts[:len(parts)-len(base)]
	if len(rel) == 2 && rel[0].key == "cn" && rel[1].key == "ou" && strings.EqualFold(rel[1].value, "clients") {
		clientID := rel[0].value
		if err := s.clients.AuthenticateClientSecret(ctx, clientID, password); err != nil {
			return bindState{}, false
		}
		prefix, found, err := s.clients.ClientGroupPrefix(ctx, clientID)
		if err != nil || !found {
			return bindState{}, false
		}
		return bindState{clientID: clientID, service: true, prefix: prefix}, true
	}
	if len(rel) == 4 && rel[0].key == "uid" && rel[1].key == "ou" && strings.EqualFold(rel[1].value, "people") && rel[2].key == "cn" && rel[3].key == "ou" && strings.EqualFold(rel[3].value, "clients") {
		clientID, uid := rel[2].value, rel[0].value
		prefix, found, err := s.clients.ClientGroupPrefix(ctx, clientID)
		if err != nil || !found {
			return bindState{}, false
		}
		auth, err := s.identity.Authenticate(ctx, uid, []byte(password))
		if err != nil || auth.Subject == "" {
			return bindState{}, false
		}
		principal, err := s.rbac.ResolvePrincipal(ctx, auth.Subject)
		if err != nil || !hasRole(principal, pamRole) {
			return bindState{}, false
		}
		if prefix != "" && !hasGroupPrefix(principal, prefix) {
			return bindState{}, false
		}
		return bindState{clientID: clientID, subject: auth.Subject, prefix: prefix}, true
	}
	return bindState{}, false
}

func hasRole(principal rbac.Principal, name string) bool {
	for _, role := range principal.Roles {
		if role.Name == name {
			return true
		}
	}
	return false
}

func hasGroupPrefix(principal rbac.Principal, prefix string) bool {
	for _, group := range principal.Groups {
		if strings.HasPrefix(group.Name, prefix) {
			return true
		}
	}
	return false
}

type entry struct {
	dn    string
	attrs map[string][]string
}

func (s *Server) handleSearch(w ldapserver.ResponseWriter, m *ldapserver.Message) {
	state, _ := m.Client.GetData().(bindState)
	if state.clientID == "" {
		w.Write(ldapserver.NewSearchResultDoneResponse(ldapserver.LDAPResultInsufficientAccessRights))
		return
	}
	req := m.GetSearchRequest()
	base := string(req.BaseObject())
	entries, result := s.search(context.Background(), state, base, int(req.Scope()))
	if result != 0 {
		w.Write(ldapserver.NewSearchResultDoneResponse(result))
		return
	}
	requested := make([]string, 0, len(req.Attributes()))
	for _, attribute := range req.Attributes() {
		requested = append(requested, strings.ToLower(string(attribute)))
	}
	limit := s.maxResults
	if size := int(req.SizeLimit()); size > 0 && size < limit {
		limit = size
	}
	count := 0
	for _, e := range entries {
		if !matchFilter(req.Filter(), e.attrs) {
			continue
		}
		if count >= limit {
			w.Write(ldapserver.NewSearchResultDoneResponse(ldapserver.LDAPResultSizeLimitExceeded))
			return
		}
		resultEntry := ldapserver.NewSearchResultEntry(e.dn)
		for name, values := range e.attrs {
			if !requestedAttribute(requested, name) || len(values) == 0 {
				continue
			}
			converted := make([]ldap.AttributeValue, 0, len(values))
			for _, value := range values {
				converted = append(converted, ldap.AttributeValue(value))
			}
			resultEntry.AddAttribute(ldap.AttributeDescription(name), converted...)
		}
		w.Write(resultEntry)
		count++
	}
	w.Write(ldapserver.NewSearchResultDoneResponse(ldapserver.LDAPResultSuccess))
}

func requestedAttribute(requested []string, name string) bool {
	if len(requested) == 0 {
		return true
	}
	name = strings.ToLower(name)
	for _, want := range requested {
		if want == "*" || want == "+" || want == name {
			return true
		}
	}
	return false
}

func attrValues(attrs map[string][]string, name string) []string {
	for key, values := range attrs {
		if strings.EqualFold(key, name) {
			return values
		}
	}
	return nil
}

func matchFilter(filter ldap.Filter, attrs map[string][]string) bool {
	switch f := filter.(type) {
	case ldap.FilterPresent:
		return len(attrValues(attrs, string(f))) > 0
	case ldap.FilterEqualityMatch:
		name := string(f.AttributeDesc())
		want := strings.ToLower(string(f.AssertionValue()))
		for _, value := range attrValues(attrs, name) {
			if strings.ToLower(value) == want {
				return true
			}
		}
		return false
	case ldap.FilterAnd:
		for _, child := range f {
			if !matchFilter(child, attrs) {
				return false
			}
		}
		return true
	case ldap.FilterOr:
		for _, child := range f {
			if matchFilter(child, attrs) {
				return true
			}
		}
		return false
	case ldap.FilterNot:
		return !matchFilter(f.Filter, attrs)
	default:
		return false
	}
}

func (s *Server) search(ctx context.Context, state bindState, base string, scope int) ([]entry, int) {
	if scope < 0 || scope > 2 {
		return nil, ldapserver.LDAPResultProtocolError
	}
	if strings.TrimSpace(base) == "" {
		if scope != 0 {
			return nil, ldapserver.LDAPResultUnwillingToPerform
		}
		return []entry{{dn: "", attrs: map[string][]string{
			"objectClass": {"top"}, "namingContexts": {s.baseDN}, "supportedLDAPVersion": {"3"}, "vendorName": {"GoAuthy"},
		}}}, 0
	}
	entries, err := s.directoryEntries(ctx, state)
	if err != nil {
		return nil, ldapserver.LDAPResultOperationsError
	}
	baseNorm := normalizedDN(base)
	if baseNorm == "" {
		return nil, ldapserver.LDAPResultInvalidDNSyntax
	}
	clientNorm := normalizedDN(s.clientDN(state.clientID))
	if baseNorm != s.baseDN && baseNorm != clientNorm && !strings.HasSuffix(baseNorm, ","+s.baseDN) {
		return nil, ldapserver.LDAPResultNoSuchObject
	}
	out := make([]entry, 0, len(entries))
	for _, e := range entries {
		candidate := normalizedDN(e.dn)
		if candidate == "" {
			continue
		}
		switch scope {
		case 0:
			if candidate == baseNorm {
				out = append(out, e)
			}
		case 1:
			if strings.HasSuffix(candidate, ","+baseNorm) && !strings.Contains(strings.TrimSuffix(candidate, ","+baseNorm), ",") {
				out = append(out, e)
			}
		case 2:
			if candidate == baseNorm || strings.HasSuffix(candidate, ","+baseNorm) {
				out = append(out, e)
			}
		}
	}
	if len(out) == 0 {
		return nil, ldapserver.LDAPResultNoSuchObject
	}
	return out, 0
}

func (s *Server) directoryEntries(ctx context.Context, state bindState) ([]entry, error) {
	subjects := []string{}
	if state.service {
		list, err := s.ids.Subjects(ctx, s.maxResults)
		if err != nil {
			return nil, err
		}
		subjects = list
	} else {
		subjects = append(subjects, state.subject)
	}
	type userEntry struct {
		subject  string
		profile  identity.AccountProfile
		groups   []string
		uidName  string
		uid, gid int64
	}
	users := make([]userEntry, 0, len(subjects))
	type groupMember struct{ dn, uid string }
	groupMembers := map[string][]groupMember{}
	primaryGID := map[string]int64{}
	for _, subject := range subjects {
		profile, err := s.identity.AccountProfileBySubject(ctx, subject)
		if err != nil {
			continue
		}
		principal, err := s.rbac.ResolvePrincipal(ctx, subject)
		if err != nil || !hasRole(principal, pamRole) {
			continue
		}
		groups := make([]string, 0, len(principal.Groups))
		for _, group := range principal.Groups {
			if state.prefix == "" || strings.HasPrefix(group.Name, state.prefix) {
				groups = append(groups, group.Name)
			}
		}
		if state.prefix != "" && len(groups) == 0 {
			continue
		}
		uidName := profile.PreferredUsername
		if uidName == "" {
			uidName = profile.Username
		}
		if uidName == "" {
			continue
		}
		uid, gid, err := s.ids.EnsureUserID(ctx, subject)
		if err != nil {
			return nil, err
		}
		users = append(users, userEntry{subject: subject, profile: profile, groups: groups, uidName: uidName, uid: uid, gid: gid})
	}
	clientDN := s.clientDN(state.clientID)
	entries := make([]entry, 0, 3+len(users)*2)
	if state.service {
		entries = append(entries,
			entry{dn: clientDN, attrs: map[string][]string{"objectClass": {"top", "applicationProcess"}, "cn": {state.clientID}}},
			entry{dn: "ou=people," + clientDN, attrs: map[string][]string{"objectClass": {"top", "organizationalUnit"}, "ou": {"people"}}},
			entry{dn: "ou=groups," + clientDN, attrs: map[string][]string{"objectClass": {"top", "organizationalUnit"}, "ou": {"groups"}}},
		)
	}
	for _, user := range users {
		uid := user.uidName
		dn := s.userDN(uid, state.clientID)
		name := strings.TrimSpace(user.profile.GivenName + " " + user.profile.FamilyName)
		if name == "" {
			name = uid
		}
		memberOf := make([]string, 0, len(user.groups))
		for _, group := range user.groups {
			memberOf = append(memberOf, s.groupDN(group, state.clientID))
			groupMembers[group] = append(groupMembers[group], groupMember{dn: dn, uid: uid})
		}
		attrs := map[string][]string{
			"objectClass": {"top", "person", "organizationalPerson", "inetOrgPerson", "posixAccount"},
			"uid":         {uid}, "cn": {name}, "displayName": {name}, "gecos": {name},
			"uidNumber": {strconv.FormatInt(user.uid, 10)}, "gidNumber": {strconv.FormatInt(user.gid, 10)},
			"homeDirectory": {"/home/" + uid}, "loginShell": {"/bin/bash"},
			"mail": {user.profile.Email}, "entryUUID": {user.subject},
		}
		if user.profile.GivenName != "" {
			attrs["givenName"] = []string{user.profile.GivenName}
		}
		if user.profile.FamilyName != "" {
			attrs["sn"] = []string{user.profile.FamilyName}
		}
		if len(memberOf) > 0 {
			attrs["memberOf"] = memberOf
		}
		entries = append(entries, entry{dn: dn, attrs: attrs})
	}
	// A POSIX account needs a primary group entry that carries its gidNumber.
	// Synthesize one named after the uid unless a real RBAC group already uses
	// that name.
	for _, user := range users {
		primaryName := user.uidName
		for suffix := 0; ; suffix++ {
			if _, exists := groupMembers[primaryName]; !exists {
				break
			}
			primaryName = user.uidName + "-primary"
			if suffix > 0 {
				primaryName += strconv.Itoa(suffix)
			}
		}
		groupMembers[primaryName] = []groupMember{{dn: s.userDN(user.uidName, state.clientID), uid: user.uidName}}
		primaryGID[primaryName] = user.gid
	}
	for group, members := range groupMembers {
		gid, ok := primaryGID[group]
		if !ok {
			allocated, err := s.ids.EnsureGroupID(ctx, group)
			if err != nil {
				return nil, err
			}
			gid = allocated
		}
		dns := make([]string, 0, len(members))
		uids := make([]string, 0, len(members))
		for _, member := range members {
			dns = append(dns, member.dn)
			uids = append(uids, member.uid)
		}
		entries = append(entries, entry{dn: s.groupDN(group, state.clientID), attrs: map[string][]string{
			"objectClass": {"top", "groupOfNames", "groupOfUniqueNames", "posixGroup"}, "cn": {group},
			"gidNumber": {strconv.FormatInt(gid, 10)}, "memberUid": uids,
			"member": dns, "uniqueMember": dns,
		}})
	}
	return entries, nil
}
