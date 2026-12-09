package main

import "testing"

func TestLDAPConfigFromEnv(t *testing.T) {
	t.Parallel()
	getenv := func(values map[string]string) func(string) string {
		return func(name string) string { return values[name] }
	}
	if cfg, err := ldapConfigFromEnv(getenv(nil)); err != nil || cfg != nil {
		t.Fatalf("disabled cfg=%+v err=%v", cfg, err)
	}
	valid := map[string]string{
		"GOAUTHY_LDAP_ENABLED": "true", "GOAUTHY_LDAP_PLAINTEXT": "true",
		"GOAUTHY_LDAP_LISTEN": "127.0.0.1:1389", "GOAUTHY_LDAP_BASE_DN": "dc=example,dc=test",
	}
	cfg, err := ldapConfigFromEnv(getenv(valid))
	if err != nil || cfg == nil || cfg.listen != "127.0.0.1:1389" || cfg.baseDN != "dc=example,dc=test" || !cfg.plaintext || cfg.maxResults != 200 || cfg.maxConns != 64 {
		t.Fatalf("valid cfg=%+v err=%v", cfg, err)
	}
	for _, test := range []struct {
		name   string
		mutate func(map[string]string)
	}{
		{name: "tls requires files", mutate: func(values map[string]string) { delete(values, "GOAUTHY_LDAP_PLAINTEXT") }},
		{name: "invalid enabled", mutate: func(values map[string]string) { values["GOAUTHY_LDAP_ENABLED"] = "yes" }},
		{name: "invalid plaintext", mutate: func(values map[string]string) { values["GOAUTHY_LDAP_PLAINTEXT"] = "yes" }},
		{name: "zero results", mutate: func(values map[string]string) { values["GOAUTHY_LDAP_MAX_RESULTS"] = "0" }},
		{name: "excess results", mutate: func(values map[string]string) { values["GOAUTHY_LDAP_MAX_RESULTS"] = "1001" }},
		{name: "zero connections", mutate: func(values map[string]string) { values["GOAUTHY_LDAP_MAX_CONNECTIONS"] = "0" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			values := make(map[string]string, len(valid))
			for key, value := range valid {
				values[key] = value
			}
			test.mutate(values)
			if cfg, err := ldapConfigFromEnv(getenv(values)); err == nil || cfg != nil {
				t.Fatalf("cfg=%+v err=%v", cfg, err)
			}
		})
	}
}
