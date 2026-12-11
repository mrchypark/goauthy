package ldapdir

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/rbac"
	"github.com/vjeantet/ldapserver"
)

type fakeIDs struct{}

func (fakeIDs) Subjects(context.Context, int) ([]string, error) {
	return []string{"user-1", "user-2"}, nil
}
func (fakeIDs) EnsureUserID(_ context.Context, subject string) (int64, int64, error) {
	if subject == "user-2" {
		return 20002, 30002, nil
	}
	return 20001, 30001, nil
}
func (fakeIDs) EnsureGroupID(context.Context, string) (int64, error) { return 40001, nil }

type fakeIdentity struct {
	passwords map[string]string
	profiles  map[string]identity.AccountProfile
}

func (f *fakeIdentity) Authenticate(_ context.Context, username string, password []byte) (identity.Authentication, error) {
	for subject, want := range f.passwords {
		if f.profiles[subject].Username == username && want == string(password) {
			return identity.Authentication{Subject: subject}, nil
		}
	}
	return identity.Authentication{}, identity.ErrInvalidCredentials
}

func (f *fakeIdentity) UserBySubject(_ context.Context, subject string) (identity.User, error) {
	profile, ok := f.profiles[subject]
	if !ok {
		return identity.User{}, identity.ErrInactiveSubject
	}
	return identity.User{Subject: subject, Username: profile.Username}, nil
}

func (f *fakeIdentity) AccountProfileBySubject(_ context.Context, subject string) (identity.AccountProfile, error) {
	profile, ok := f.profiles[subject]
	if !ok {
		return identity.AccountProfile{}, identity.ErrInactiveSubject
	}
	return profile, nil
}

type fakeRBAC struct{ principals map[string]rbac.Principal }

func (f *fakeRBAC) ResolvePrincipal(_ context.Context, subject string) (rbac.Principal, error) {
	principal, ok := f.principals[subject]
	if !ok {
		return rbac.Principal{}, rbac.ErrNotFound
	}
	return principal, nil
}

type fakeClients struct {
	secrets map[string]string
	prefix  map[string]string
	found   map[string]bool
}

func (f *fakeClients) AuthenticateClientSecret(_ context.Context, clientID, secret string) error {
	if f.secrets[clientID] != secret || secret == "" {
		return errors.New("invalid client")
	}
	return nil
}

func (f *fakeClients) ClientGroupPrefix(_ context.Context, clientID string) (string, bool, error) {
	return f.prefix[clientID], f.found[clientID], nil
}

func testDirectory(t *testing.T) (*Server, string) {
	t.Helper()
	identityStore := &fakeIdentity{
		passwords: map[string]string{"user-1": "password-1", "user-2": "password-2"},
		profiles: map[string]identity.AccountProfile{
			"user-1": {Subject: "user-1", Username: "alice", Email: "alice@example.test", PreferredUsername: "alice", GivenName: "Alice", FamilyName: "Example"},
			"user-2": {Subject: "user-2", Username: "bob", Email: "bob@example.test", PreferredUsername: "bob", GivenName: "Bob"},
		},
	}
	rbacStore := &fakeRBAC{principals: map[string]rbac.Principal{
		"user-1": {Roles: []rbac.Entity{{Name: pamRole}}, Groups: []rbac.Entity{{Name: "team/a"}}},
		"user-2": {Roles: []rbac.Entity{{Name: pamRole}}, Groups: []rbac.Entity{{Name: "other/b"}}},
	}}
	clients := &fakeClients{secrets: map[string]string{"client-a": "client-secret-a"}, prefix: map[string]string{"client-a": "team/"}, found: map[string]bool{"client-a": true}}
	directory, err := New(Config{BaseDN: "dc=example,dc=test", MaxResults: 50}, identityStore, rbacStore, clients, fakeIDs{})
	if err != nil {
		t.Fatal(err)
	}
	srv := ldapserver.NewServer()
	srv.Handler = directory.Handler()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return directory, "ldap://" + ln.Addr().String()
}

func TestLDAPBindAndSearch(t *testing.T) {
	t.Parallel()
	_, address := testDirectory(t)
	base := "dc=example,dc=test"
	clientDN := "cn=client-a,ou=clients," + base
	userDN := "uid=alice,ou=people," + clientDN

	conn, err := ldap.DialURL(address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.Bind(userDN, "password-1"); err != nil {
		t.Fatalf("user bind: %v", err)
	}
	result, err := conn.Search(ldap.NewSearchRequest(clientDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"uid", "cn", "mail", "memberOf", "uidNumber", "gidNumber", "homeDirectory"}, nil))
	if err != nil || len(result.Entries) != 3 {
		t.Fatalf("user search entries=%d err=%v", len(result.Entries), err)
	}
	var userEntry *ldap.Entry
	for _, entry := range result.Entries {
		if entry.DN == userDN {
			userEntry = entry
		}
	}
	if userEntry == nil || userEntry.GetAttributeValue("uid") != "alice" || userEntry.GetAttributeValue("mail") != "alice@example.test" || userEntry.GetAttributeValue("memberOf") == "" || userEntry.GetAttributeValue("uidNumber") != "20001" || userEntry.GetAttributeValue("gidNumber") != "30001" || userEntry.GetAttributeValue("homeDirectory") != "/home/alice" {
		t.Fatalf("user entry=%+v", userEntry)
	}
	if other, err := conn.Search(ldap.NewSearchRequest(clientDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid=bob)", []string{"uid"}, nil)); err != nil || len(other.Entries) != 0 {
		t.Fatalf("user bind enumerated another subject entries=%d err=%v", len(other.Entries), err)
	}

	service, err := ldap.DialURL(address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = service.Close() })
	if err := service.Bind(clientDN, "client-secret-a"); err != nil {
		t.Fatalf("service bind: %v", err)
	}
	all, err := service.Search(ldap.NewSearchRequest(clientDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"uid", "cn"}, nil))
	if err != nil {
		t.Fatal(err)
	}
	dns := map[string]bool{}
	for _, entry := range all.Entries {
		dns[entry.DN] = true
	}
	if !dns[userDN] || dns["uid=bob,ou=people,"+clientDN] {
		t.Fatalf("service search DNs=%v", dns)
	}
	filtered, err := service.Search(ldap.NewSearchRequest(clientDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid=alice)", []string{"cn"}, nil))
	if err != nil || len(filtered.Entries) != 1 {
		t.Fatalf("filtered entries=%d err=%v", len(filtered.Entries), err)
	}
	if empty, err := service.Search(ldap.NewSearchRequest(clientDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid=nobody)", []string{"cn"}, nil)); err != nil || len(empty.Entries) != 0 {
		t.Fatalf("empty result entries=%d err=%v", len(empty.Entries), err)
	}
}

func TestLDAPRejectsWrongPasswordAndAnonymousSearch(t *testing.T) {
	t.Parallel()
	_, address := testDirectory(t)
	base := "dc=example,dc=test"
	conn, err := ldap.DialURL(address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, nil)); err == nil {
		t.Fatal("anonymous search succeeded")
	}
	if err := conn.Bind("uid=alice,ou=people,cn=client-a,ou=clients,"+base, "wrong"); err == nil {
		t.Fatal("wrong password accepted")
	}
	if err := conn.Bind("uid=alice,ou=people,cn=other,ou=clients,"+base, "password-1"); err == nil {
		t.Fatal("unknown client accepted")
	}
}

func TestLDAPRootDSE(t *testing.T) {
	t.Parallel()
	_, address := testDirectory(t)
	conn, err := ldap.DialURL(address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.Bind("cn=client-a,ou=clients,dc=example,dc=test", "client-secret-a"); err != nil {
		t.Fatal(err)
	}
	result, err := conn.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=*)", []string{"namingContexts", "supportedLDAPVersion"}, nil))
	if err != nil || len(result.Entries) != 1 || result.Entries[0].GetAttributeValue("namingContexts") != "dc=example,dc=test" {
		t.Fatalf("root DSE=%+v err=%v", result, err)
	}
}

func TestPrimaryGroupNameCollisionUsesSuffix(t *testing.T) {
	t.Parallel()
	identityStore := &fakeIdentity{
		passwords: map[string]string{"user-1": "password-1"},
		profiles: map[string]identity.AccountProfile{
			"user-1": {Subject: "user-1", Username: "alice", PreferredUsername: "alice"},
		},
	}
	rbacStore := &fakeRBAC{principals: map[string]rbac.Principal{
		"user-1": {Roles: []rbac.Entity{{Name: pamRole}}, Groups: []rbac.Entity{{Name: "alice"}}},
	}}
	clients := &fakeClients{secrets: map[string]string{"client-a": "client-secret-a"}, found: map[string]bool{"client-a": true}}
	directory, err := New(Config{BaseDN: "dc=example,dc=test"}, identityStore, rbacStore, clients, fakeIDs{})
	if err != nil {
		t.Fatal(err)
	}
	entries, err := directory.directoryEntries(t.Context(), bindState{clientID: "client-a", service: true})
	if err != nil {
		t.Fatal(err)
	}
	foundPrimary, foundRBAC := false, false
	for _, entry := range entries {
		switch entry.dn {
		case "cn=alice-primary,ou=groups,cn=client-a,ou=clients,dc=example,dc=test":
			foundPrimary = len(entry.attrs["gidNumber"]) == 1 && entry.attrs["gidNumber"][0] == "30001"
		case "cn=alice,ou=groups,cn=client-a,ou=clients,dc=example,dc=test":
			foundRBAC = len(entry.attrs["gidNumber"]) == 1 && entry.attrs["gidNumber"][0] == "40001"
		}
	}
	if !foundPrimary || !foundRBAC {
		t.Fatalf("primary group collision handling: primary=%v rbac=%v", foundPrimary, foundRBAC)
	}
}
