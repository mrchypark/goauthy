package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/credential"
)

func writeTestFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func applicationConfigTestEnv(t *testing.T, overrides map[string]string) func(string) string {
	t.Helper()
	secretDir := t.TempDir()
	values := map[string]string{
		"GOAUTHY_RHIZA_PROFILE": "dev",
		"GOAUTHY_CLUSTER_ID":    "test-cluster",
		"GOAUTHY_NODE_ID":       "test-node",
		"GOAUTHY_DATA_DIR":      filepath.Join(t.TempDir(), "data"),
		// GA-CONFIG-001: the preflight loads both deployment secrets, so a valid
		// configuration needs readable files unless a case overrides the path.
		"GOAUTHY_OAUTH_HMAC_SECRET_FILE":       writeTestFile(t, secretDir, "oauth-hmac", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))),
		"GOAUTHY_BOOTSTRAP_CLIENT_SECRET_FILE": writeTestFile(t, secretDir, "bootstrap-client", strings.Repeat("c", 32)),
	}
	for name, value := range overrides {
		values[name] = value
	}
	return func(name string) string { return values[name] }
}

func TestRunConfigCommandCheckValidatesWithoutStartingRuntime(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := runConfigCommand([]string{"check"}, applicationConfigTestEnv(t, nil), &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "configuration valid\n" {
		t.Fatalf("output = %q", out.String())
	}
}

func TestRunConfigCommandRejectsInvalidRuntimeConfig(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	err := runConfigCommand([]string{"check"}, applicationConfigTestEnv(t, map[string]string{
		"GOAUTHY_RHIZA_PROFILE": "invalid",
	}), &out)
	if err == nil || !strings.Contains(err.Error(), "GOAUTHY_RHIZA_PROFILE") {
		t.Fatalf("error = %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("unexpected output = %q", out.String())
	}
}

func TestRunConfigCommandRejectsGlobalBrandBootstrapClientID(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	err := runConfigCommand([]string{"check"}, applicationConfigTestEnv(t, map[string]string{
		"GOAUTHY_BOOTSTRAP_CLIENT_ID": branding.GlobalBrandID,
	}), &out)
	if err == nil || !strings.Contains(err.Error(), "GOAUTHY_BOOTSTRAP_CLIENT_ID") {
		t.Fatalf("error = %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("unexpected output = %q", out.String())
	}
}

func TestRunConfigCommandDumpEffectiveRedactsStorageCredentials(t *testing.T) {
	t.Parallel()
	getenv := applicationConfigTestEnv(t, map[string]string{
		"GOAUTHY_RHIZA_PROFILE":                 "standalone",
		"GOAUTHY_RHIZA_OBJECT_STORE_BUCKET":     "test-bucket",
		"GOAUTHY_RHIZA_OBJECT_STORE_PREFIX":     "goauthy/test",
		"GOAUTHY_RHIZA_OBJECT_STORE_ACCESS_KEY": "access-secret",
		"GOAUTHY_RHIZA_OBJECT_STORE_SECRET_KEY": "storage-secret",
	})
	var out bytes.Buffer
	if err := runConfigCommand([]string{"dump-effective"}, getenv, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "access-secret") || strings.Contains(out.String(), "storage-secret") {
		t.Fatalf("effective configuration exposed storage credentials: %s", out.String())
	}
	var decoded effectiveConfig
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Storage.Profile != "standalone" || decoded.Storage.ObjectStoreBucket != "test-bucket" || !decoded.Storage.StaticCredentials {
		t.Fatalf("unexpected storage summary: %+v", decoded.Storage)
	}
}

func TestRunConfigCommandRejectsUnknownAction(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := runConfigCommand([]string{"unknown"}, applicationConfigTestEnv(t, nil), &out); err == nil {
		t.Fatal("unknown config action accepted")
	}
}

// GA-CONFIG-001: every runtime parser that used to fail after Rhiza was opened
// must fail through the configuration command, before any storage side effect.
func TestRunConfigCommandRejectsInvalidRuntimeConfiguration(t *testing.T) {
	t.Parallel()
	dataDir := filepath.Join(t.TempDir(), "data")
	tokenFile := filepath.Join(t.TempDir(), "dcr-token")
	if err := os.WriteFile(tokenFile, []byte(strings.Repeat("a", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	credentialDir := t.TempDir()
	resetKeyFile := filepath.Join(credentialDir, "password-reset-key")
	if err := os.WriteFile(resetKeyFile, bytes.Repeat([]byte{'k'}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	hasher, err := credential.NewHasher(credential.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	phc, err := hasher.Hash(context.Background(), []byte("CorrectHorse42"))
	if err != nil {
		t.Fatal(err)
	}
	phcFile := filepath.Join(credentialDir, "bootstrap-user.phc")
	if err := os.WriteFile(phcFile, []byte(phc+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fedcmFile := writeTestFile(t, credentialDir, "fedcm.json", `{"client_origins":{"rp-client":"https://rp.example.test"},"login_url":"/auth/login"}`)
	passkeyKeyFile := filepath.Join(credentialDir, "passkey-key")
	if err := os.WriteFile(passkeyKeyFile, bytes.Repeat([]byte{7}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name    string
		env     map[string]string
		wantErr string
	}{
		{name: "argon2 policy", env: map[string]string{"GOAUTHY_ARGON2_MEMORY_KIB": "8192"}, wantErr: "invalid Argon2 password policy"},
		{name: "argon2 memory budget floor", env: map[string]string{"GOAUTHY_ARGON2_MEMORY_BUDGET_KIB": "131071"}, wantErr: "invalid Argon2 password policy"},
		{name: "argon2 memory budget syntax", env: map[string]string{"GOAUTHY_ARGON2_MEMORY_BUDGET_KIB": "+131072"}, wantErr: "GOAUTHY_ARGON2_MEMORY_BUDGET_KIB"},
		{name: "argon2 memory budget overflow", env: map[string]string{"GOAUTHY_ARGON2_MEMORY_BUDGET_KIB": "4294967296"}, wantErr: "GOAUTHY_ARGON2_MEMORY_BUDGET_KIB"},
		{name: "impossible password policy", env: map[string]string{"GOAUTHY_PASSWORD_LENGTH_MAX": "14", "GOAUTHY_PASSWORD_LOWER_CASE": "8", "GOAUTHY_PASSWORD_UPPER_CASE": "8"}, wantErr: "invalid password rules"},
		{name: "dcr anonymous", env: map[string]string{"GOAUTHY_DCR_ANONYMOUS": "yes"}, wantErr: "GOAUTHY_DCR_ANONYMOUS"},
		{name: "dcr anonymous cleanup", env: map[string]string{"GOAUTHY_DCR_ANONYMOUS": "true", "GOAUTHY_DCR_ANONYMOUS_CLEANUP_LIMIT": "0"}, wantErr: "GOAUTHY_DCR_ANONYMOUS_CLEANUP_LIMIT"},
		{name: "dcr token and anonymous", env: map[string]string{"GOAUTHY_DCR_ANONYMOUS": "true", "GOAUTHY_DCR_REGISTRATION_TOKEN_FILE": tokenFile}, wantErr: "cannot both be configured"},
		{name: "scopes", env: map[string]string{"GOAUTHY_DCR_DEFAULT_SCOPES": "openid unknown"}, wantErr: "GOAUTHY_DCR_ALLOWED_SCOPES"},
		{name: "hosted resource", env: map[string]string{"GOAUTHY_CONNECTIONS_RESOURCE": "https://example.test/connections"}, wantErr: "GOAUTHY_CONNECTIONS_RESOURCE"},
		{name: "event retention", env: map[string]string{"GOAUTHY_EVENTS_CLEANUP_DAYS": "0"}, wantErr: "GOAUTHY_EVENTS_CLEANUP_DAYS"},
		{name: "notification generation", env: map[string]string{"GOAUTHY_EVENT_NOTIFICATION_CONFIG_GENERATION": "0"}, wantErr: "GOAUTHY_EVENT_NOTIFICATION_CONFIG_GENERATION"},
		{name: "token events", env: map[string]string{"GOAUTHY_EVENT_GENERATE_TOKEN_ISSUED": "maybe"}, wantErr: "GOAUTHY_EVENT_GENERATE_TOKEN_ISSUED"},
		{name: "account expiry", env: map[string]string{"GOAUTHY_USER_EXPIRY_INTERVAL_MINUTES": "0"}, wantErr: "GOAUTHY_USER_EXPIRY_INTERVAL_MINUTES"},
		{name: "browser id mode", env: map[string]string{"GOAUTHY_BROWSER_ID_COOKIE_MODE": "loose"}, wantErr: "GOAUTHY_BROWSER_ID_COOKIE_MODE"},
		{name: "subject prefix", env: map[string]string{"GOAUTHY_EMAIL_SUB_PREFIX": "bad\nprefix"}, wantErr: "GOAUTHY_EMAIL_SUB_PREFIX"},
		{name: "session idle timeout", env: map[string]string{"GOAUTHY_BROWSER_SESSION_IDLE_TIMEOUT": "1s"}, wantErr: "GOAUTHY_BROWSER_SESSION_IDLE_TIMEOUT"},
		{name: "rhiza startup timeout", env: map[string]string{"GOAUTHY_RHIZA_STARTUP_TIMEOUT": "500ms"}, wantErr: "GOAUTHY_RHIZA_STARTUP_TIMEOUT"},
		{name: "backchannel exceptions", env: map[string]string{"GOAUTHY_BOOTSTRAP_BACKCHANNEL_ALLOW_HTTP": "true"}, wantErr: "GOAUTHY_BOOTSTRAP_BACKCHANNEL_LOGOUT_URI"},
		{name: "trusted proxies", env: map[string]string{"GOAUTHY_TRUSTED_PROXIES": "not-a-cidr"}, wantErr: "GOAUTHY_TRUSTED_PROXIES"},
		{name: "geoblock policy", env: map[string]string{"GOAUTHY_GEOBLOCK_ENABLED": "true"}, wantErr: "GOAUTHY_GEOBLOCK_TYPE"},
		{name: "geoblock header", env: map[string]string{"GOAUTHY_GEOBLOCK_ENABLED": "true", "GOAUTHY_GEOBLOCK_TYPE": "blacklist", "GOAUTHY_GEOBLOCK_COUNTRIES": "DE", "GOAUTHY_GEOBLOCK_COUNTRY_HEADER": "X-Country"}, wantErr: "GOAUTHY_GEOBLOCK_COUNTRY_HEADER"},
		{name: "metrics address", env: map[string]string{"GOAUTHY_METRICS_LISTEN_ADDR": "127.0.0.1"}, wantErr: "GOAUTHY_METRICS_LISTEN_ADDR"},
		{name: "metrics token required", env: map[string]string{"GOAUTHY_METRICS_LISTEN_ADDR": "127.0.0.1:9100"}, wantErr: "GOAUTHY_METRICS_TOKEN_FILE"},
		{name: "bootstrap audience", env: map[string]string{"GOAUTHY_BOOTSTRAP_DEFAULT_AUD": " https://example.test"}, wantErr: "GOAUTHY_BOOTSTRAP_DEFAULT_AUD"},
		{name: "forced mfa without passkey", env: map[string]string{"GOAUTHY_BOOTSTRAP_FORCE_MFA": "true"}, wantErr: "GOAUTHY_BOOTSTRAP_FORCE_MFA"},
		{name: "bootstrap roles without credential", env: map[string]string{"GOAUTHY_BOOTSTRAP_USER_ROLES": `["admin"]`}, wantErr: "GOAUTHY_BOOTSTRAP_USER_PASSWORD_PHC_FILE"},
		{name: "missing bootstrap credential file", env: map[string]string{"GOAUTHY_BOOTSTRAP_USER_PASSWORD_PHC_FILE": filepath.Join(credentialDir, "missing.phc")}, wantErr: "bootstrap user password credential"},
		{name: "bootstrap credential structure", env: map[string]string{"GOAUTHY_BOOTSTRAP_USER_PASSWORD_PHC_FILE": writeTestFile(t, credentialDir, "malformed.phc", "$argon2id$v=19$m=8192")}, wantErr: "bootstrap user password credential"},
		{name: "recovery without reset key", env: map[string]string{"GOAUTHY_PASSWORD_RECOVERY_ENABLED": "true"}, wantErr: "GOAUTHY_PASSWORD_RESET_KEY_FILE"},
		{name: "recovery without bootstrap email", env: map[string]string{"GOAUTHY_PASSWORD_RECOVERY_ENABLED": "true", "GOAUTHY_PASSWORD_RESET_KEY_FILE": resetKeyFile, "GOAUTHY_BOOTSTRAP_USER_PASSWORD_PHC_FILE": phcFile}, wantErr: "GOAUTHY_BOOTSTRAP_USER_EMAIL"},
		// GA66-CONFIG-002: conditions startup only rejected after Rhiza was
		// opened and bootstrap mutations had committed.
		{name: "backchannel endpoint", env: map[string]string{"GOAUTHY_BOOTSTRAP_BACKCHANNEL_LOGOUT_URI": "not-a-url"}, wantErr: "invalid bootstrap back-channel logout endpoint"},
		{name: "backchannel endpoint without http exception", env: map[string]string{"GOAUTHY_BOOTSTRAP_BACKCHANNEL_LOGOUT_URI": "http://logout.example.test/hook"}, wantErr: "invalid bootstrap back-channel logout endpoint"},
		{name: "fedcm with forced mfa", env: map[string]string{"GOAUTHY_FEDCM_CONFIG_FILE": fedcmFile, "GOAUTHY_BOOTSTRAP_FORCE_MFA": "true", "GOAUTHY_PASSKEY_RP_ID": "id.example.test", "GOAUTHY_PASSKEY_ORIGINS": "https://id.example.test", "GOAUTHY_PASSKEY_KEY_FILE": passkeyKeyFile}, wantErr: "FedCM cannot be enabled while bootstrap forced-MFA is active"},
		{name: "generated secrets without api key input", env: map[string]string{"GOAUTHY_BOOTSTRAP_GENERATED_SECRETS_FILE": filepath.Join(credentialDir, "generated-secrets.json"), "GOAUTHY_BOOTSTRAP_GENERATED_SECRETS_TTL_SECONDS": "900"}, wantErr: "generated bootstrap requires API-key bootstrap input"},
		// GA-CONFIG-001-A: the preflight runs the same document validation as
		// startup, so these conditions no longer pass the configuration check
		// and fail after Rhiza is opened.
		{name: "malformed encrypted bootstrap secret", env: map[string]string{"GOAUTHY_API_KEY_BOOTSTRAP_FILE": writeTestFile(t, credentialDir, "bad-encrypted.json", "[{\"name\":\"secret-key\",\"secret\":{\"Encrypted\":\"not-base64!!\"},\"access\":[{\"group\":\"Clients\",\"access_rights\":[\"read\"]}]}]")}, wantErr: "Encrypted secret must be base64"},
		{name: "duplicate name behind deferred encrypted entry", env: map[string]string{"GOAUTHY_API_KEY_BOOTSTRAP_FILE": writeTestFile(t, credentialDir, "deferred-duplicate.json", "[{\"name\":\"dup\",\"secret\":{\"Encrypted\":\"Y2lwaGVydGV4dA==\"},\"access\":[{\"group\":\"Clients\",\"access_rights\":[\"read\"]}]},{\"name\":\"dup\",\"secret\":{\"Encrypted\":\"Y2lwaGVydGV4dA==\"},\"access\":[{\"group\":\"Clients\",\"access_rights\":[\"read\"]}]}]")}, wantErr: "duplicate names"},
		{name: "generate mode without generated secret export", env: map[string]string{"GOAUTHY_API_KEY_BOOTSTRAP_FILE": writeTestFile(t, credentialDir, "generate.json", "[{\"name\":\"generated-key\",\"secret\":\"generate\",\"access\":[{\"group\":\"Clients\",\"access_rights\":[\"read\"]}]}]")}, wantErr: "generated-secret export"},
		// GA-CONFIG-001-B: the runtime statement budget is a preflight condition
		// too, so an oversized batch is rejected before the generated-secret
		// artifact can be written.
		{name: "bootstrap statement budget", env: map[string]string{"GOAUTHY_API_KEY_BOOTSTRAP_FILE": writeTestFile(t, credentialDir, "over-budget.json", bootstrapOverBudgetFile(t))}, wantErr: "too many entries"},
		// GA-CONFIG-001-C: the generated-secret export selects the shared path,
		// which requires a Generate entry in the selected document.
		{name: "generated secrets with plain-only bootstrap input", env: map[string]string{
			"GOAUTHY_BOOTSTRAP_GENERATED_SECRETS_FILE":        filepath.Join(credentialDir, "generated-secrets.json"),
			"GOAUTHY_BOOTSTRAP_GENERATED_SECRETS_TTL_SECONDS": "900",
			"GOAUTHY_API_KEY_BOOTSTRAP_FILE":                  writeTestFile(t, credentialDir, "plain-only-shared.json", bootstrapPlainOnlyFile(t)),
		}, wantErr: "Generate API key"},
		// GA-CONFIG-001-B: the shared command adds its own two statements, so the
		// preflight budget covers them instead of accepting a batch the shared
		// path rejects after Rhiza is open.
		{name: "shared bootstrap statement budget", env: map[string]string{
			"GOAUTHY_BOOTSTRAP_GENERATED_SECRETS_FILE":        filepath.Join(credentialDir, "generated-secrets.json"),
			"GOAUTHY_BOOTSTRAP_GENERATED_SECRETS_TTL_SECONDS": "900",
			"GOAUTHY_API_KEY_BOOTSTRAP_FILE":                  writeTestFile(t, credentialDir, "shared-over-budget.json", bootstrapSharedOverBudgetFile(t)),
		}, wantErr: "too many entries"},
		{name: "bootstrap redirect uri", env: map[string]string{"GOAUTHY_BOOTSTRAP_REDIRECT_URI": "not-a-url"}, wantErr: "invalid bootstrap OAuth redirect URI"},
		{name: "bootstrap redirect uri without https", env: map[string]string{"GOAUTHY_BOOTSTRAP_REDIRECT_URI": "http://id.example.test/callback"}, wantErr: "invalid bootstrap OAuth redirect URI"},
	} {
		t.Run(test.name, func(t *testing.T) {
			env := map[string]string{"GOAUTHY_DATA_DIR": dataDir}
			for name, value := range test.env {
				env[name] = value
			}
			var out bytes.Buffer
			err := runConfigCommand([]string{"check"}, applicationConfigTestEnv(t, env), &out)
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("error = %v want %q", err, test.wantErr)
			}
			if out.Len() != 0 {
				t.Fatalf("unexpected output = %q", out.String())
			}
			if _, statErr := os.Stat(dataDir); statErr == nil {
				t.Fatalf("configuration rejection opened storage at %s", dataDir)
			}
		})
	}
}

// bootstrapOverBudgetFile builds a bootstrap document with one more key than
// the runtime statement budget allows: two statements per key plus one per
// access right against maxBootstrapStatements.
func bootstrapOverBudgetFile(t *testing.T) string {
	t.Helper()
	entries := make([]string, 0, 22)
	for i := 0; i < 22; i++ {
		entries = append(entries, fmt.Sprintf("{\"name\":\"key-%02d\",\"secret\":{\"Plain\":\"%s\"},\"access\":[{\"group\":\"Clients\",\"access_rights\":[\"read\"]}]}", i, strings.Repeat("a", 64)))
	}
	return "[" + strings.Join(entries, ",") + "]"
}

// bootstrapPlainOnlyFile builds a valid document with no Generate entry.
func bootstrapPlainOnlyFile(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf("[{\"name\":\"plain-key\",\"secret\":{\"Plain\":\"%s\"},\"access\":[{\"group\":\"Clients\",\"access_rights\":[\"read\"]}]}]", strings.Repeat("a", 64))
}

// bootstrapSharedOverBudgetFile builds a generated-secret document whose key
// statements fit the ordinary budget but not the shared command, which adds the
// generated-secret record and the retirement fence.
func bootstrapSharedOverBudgetFile(t *testing.T) string {
	t.Helper()
	entries := make([]string, 0, 21)
	for i := 0; i < 21; i++ {
		entries = append(entries, fmt.Sprintf("{\"name\":\"gen-%02d\",\"secret\":\"generate\",\"access\":[{\"group\":\"Clients\",\"access_rights\":[\"read\"]}]}", i))
	}
	return "[" + strings.Join(entries, ",") + "]"
}

// GA-CONFIG-001: configured files are content-validated, and a valid runtime
// configuration still passes the preflight.
func TestRunConfigCommandValidatesRuntimeFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "metrics-token")
	if err := os.WriteFile(tokenFile, []byte("local-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runConfigCommand([]string{"check"}, applicationConfigTestEnv(t, map[string]string{
		"GOAUTHY_METRICS_LISTEN_ADDR":              "127.0.0.1:9100",
		"GOAUTHY_METRICS_TOKEN_FILE":               tokenFile,
		"GOAUTHY_PASSWORD_LENGTH_MAX":              "14",
		"GOAUTHY_PASSWORD_LOWER_CASE":              "8",
		"GOAUTHY_PASSWORD_UPPER_CASE":              "5",
		"GOAUTHY_TRUSTED_PROXIES":                  "10.0.0.0/8",
		"GOAUTHY_EVENTS_CLEANUP_DAYS":              "30",
		"GOAUTHY_BROWSER_SESSION_IDLE_TIMEOUT":     "30m",
		"GOAUTHY_BOOTSTRAP_BACKCHANNEL_RETRY_BASE": "30s",
	}), &out); err != nil {
		t.Fatalf("valid runtime configuration rejected: %v", err)
	}
	if out.String() != "configuration valid\n" {
		t.Fatalf("output = %q", out.String())
	}

	// GA-CONFIG-001: a credential created under an earlier Argon2 policy must not
	// block a restart under a stronger one; the identity layer keeps the exact
	// current-policy check for creation only.
	storedPHC := writeTestFile(t, dir, "stored-bootstrap.phc", "$argon2id$v=19$m=8192,t=1,p=8$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA")
	out.Reset()
	if err := runConfigCommand([]string{"check"}, applicationConfigTestEnv(t, map[string]string{
		"GOAUTHY_BOOTSTRAP_USER_PASSWORD_PHC_FILE": storedPHC,
	}), &out); err != nil {
		t.Fatalf("stored bootstrap credential under a stronger policy rejected: %v", err)
	}

	invalidToken := filepath.Join(dir, "invalid-token")
	if err := os.WriteFile(invalidToken, []byte("two words\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	saasFile := writeTestFile(t, dir, "saas.json", "{not json")
	for _, test := range []struct {
		name    string
		env     map[string]string
		wantErr string
	}{
		{name: "metrics token content", env: map[string]string{"GOAUTHY_METRICS_LISTEN_ADDR": "127.0.0.1:9100", "GOAUTHY_METRICS_TOKEN_FILE": invalidToken}, wantErr: "metrics token"},
		{name: "integration file", env: map[string]string{"GOAUTHY_SAAS_PROVIDERS_FILE": saasFile}, wantErr: "SaaS providers file"},
		{name: "hmac secret file", env: map[string]string{"GOAUTHY_OAUTH_HMAC_SECRET_FILE": invalidToken}, wantErr: "OAuth HMAC secret"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var out bytes.Buffer
			err := runConfigCommand([]string{"check"}, applicationConfigTestEnv(t, test.env), &out)
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("error = %v want %q", err, test.wantErr)
			}
		})
	}
}

// GA-CONFIG-001: the preflight loads both deployment secrets, so a missing or
// undecodable file at its default path is rejected before the configuration
// command can touch storage. Startup loads these in loadApplicationConfig, so
// the check no longer accepts a configuration that would fail after the
// storage migration and bootstrap mutations commit.
func TestRunConfigCommandRejectsInvalidDeploymentSecrets(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	dataDir := filepath.Join(dir, "data")
	env := func(name string) string {
		switch name {
		case "GOAUTHY_RHIZA_PROFILE":
			return "dev"
		case "GOAUTHY_CLUSTER_ID":
			return "test-cluster"
		case "GOAUTHY_NODE_ID":
			return "test-node"
		case "GOAUTHY_DATA_DIR":
			return dataDir
		default:
			return ""
		}
	}

	assertRejected := func(t *testing.T, wantErr string) {
		t.Helper()
		var out bytes.Buffer
		err := runConfigCommand([]string{"check"}, env, &out)
		if err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Fatalf("error = %v want %q", err, wantErr)
		}
		if out.Len() != 0 {
			t.Fatalf("rejected configuration wrote output = %q", out.String())
		}
		if _, statErr := os.Stat(dataDir); statErr == nil {
			t.Fatalf("configuration rejection opened storage at %s", dataDir)
		}
	}

	// Empty env values fall back to ./secrets/*, which do not exist yet.
	assertRejected(t, "OAuth HMAC secret")

	// A valid HMAC secret still leaves the bootstrap client secret validated.
	if err := os.MkdirAll(filepath.Join(dir, "secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(dir, "secrets"), "oauth-hmac", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	assertRejected(t, "bootstrap OAuth client secret")

	// Both secrets present makes the configuration valid again.
	writeTestFile(t, filepath.Join(dir, "secrets"), "bootstrap-client", strings.Repeat("c", 32))
	var out bytes.Buffer
	if err := runConfigCommand([]string{"check"}, env, &out); err != nil {
		t.Fatalf("valid deployment secrets rejected: %v", err)
	}
}

func TestRunConfigCommandArgonMemoryBudgetAccepted(t *testing.T) {
	t.Parallel()
	for _, raw := range []string{"0", "131072", "196608", "4294967295"} {
		t.Run(raw, func(t *testing.T) {
			getenv := applicationConfigTestEnv(t, map[string]string{"GOAUTHY_ARGON2_MEMORY_BUDGET_KIB": raw})
			// Startup uses the same loader before opening Rhiza/listeners.
			if _, err := loadApplicationConfig(getenv); err != nil {
				t.Fatalf("startup configuration=%v", err)
			}
			var out bytes.Buffer
			if err := runConfigCommand([]string{"check"}, getenv, &out); err != nil {
				t.Fatalf("config check=%v", err)
			}
		})
	}
}

func TestAPIKeyBrowserAdminQueryRoutes(t *testing.T) {
	t.Parallel()
	baseCalls := 0
	wrapped := apiKeyBrowserAdmin(func(w http.ResponseWriter, r *http.Request, _ bool) bool {
		baseCalls++
		return r.URL.RawQuery == ""
	})

	for _, tc := range []struct {
		method string
		target string
		want   bool
	}{
		{http.MethodPut, "/auth/v1/api_keys?name=team%2Fkey", true},
		{http.MethodDelete, "/auth/v1/api_keys?name=team%2Fkey", true},
		{http.MethodPut, "/auth/v1/api_keys/secret?name=team%2Fkey", true},
		{http.MethodPut, "/auth/v1/api_keys?name=a&name=b", false},
		{http.MethodPut, "/auth/v1/api_keys?other=1", false},
		{http.MethodGet, "/auth/v1/api_keys?name=team%2Fkey", false},
		{http.MethodPut, "/auth/v1/roles?name=team%2Fkey", false},
	} {
		req := httptest.NewRequest(tc.method, tc.target, nil)
		rec := httptest.NewRecorder()
		if got := wrapped(rec, req, true); got != tc.want {
			t.Fatalf("%s %s: got=%t want=%t", tc.method, tc.target, got, tc.want)
		}
	}
	if baseCalls != 7 {
		t.Fatalf("expected 7 base calls, got=%d", baseCalls)
	}
}

func TestEmailOTPRuntimeConfigValidation(t *testing.T) {
	t.Parallel()
	resetKeyFile := writeTestFile(t, t.TempDir(), "reset-key", strings.Repeat("k", 32))
	for _, tc := range []struct {
		name      string
		overrides map[string]string
		wantErr   string
	}{
		{
			name:      "invalid email otp bool",
			overrides: map[string]string{"GOAUTHY_EMAIL_OTP_ENABLED": "not-a-bool"},
			wantErr:   "GOAUTHY_EMAIL_OTP_ENABLED",
		},
		{
			name:      "email otp without password recovery",
			overrides: map[string]string{"GOAUTHY_EMAIL_OTP_ENABLED": "true"},
			wantErr:   "GOAUTHY_PASSWORD_RECOVERY_ENABLED",
		},
		{
			name: "email otp without smtp host",
			overrides: map[string]string{
				"GOAUTHY_EMAIL_OTP_ENABLED":         "true",
				"GOAUTHY_PASSWORD_RECOVERY_ENABLED": "true",
				"GOAUTHY_PASSWORD_RESET_KEY_FILE":   resetKeyFile,
			},
			wantErr: "invalid SMTP host",
		},
		{
			name:      "missing email templates file",
			overrides: map[string]string{"GOAUTHY_EMAIL_TEMPLATES_FILE": filepath.Join(t.TempDir(), "missing.json")},
			wantErr:   "load email templates",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			getenv := applicationConfigTestEnv(t, tc.overrides)
			var out bytes.Buffer
			err := runConfigCommand([]string{"check"}, getenv, &out)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err=%v want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestManagedHAConfigCheckAcceptsWithoutEmbeddedProfile(t *testing.T) {
	t.Parallel()
	secretDir := t.TempDir()
	values := map[string]string{
		"GOAUTHY_MANAGED_HA":                   "true",
		"RHIZA_CLUSTER_NAME":                   "goauthy-ha",
		"RHIZA_CLUSTER_UID":                    "cr-uid-001",
		"POD_NAMESPACE":                        "goauthy",
		"POD_NAME":                             "goauthy-0",
		"POD_UID":                              "pod-uid-001",
		"GOAUTHY_OAUTH_HMAC_SECRET_FILE":       writeTestFile(t, secretDir, "oauth-hmac", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))),
		"GOAUTHY_BOOTSTRAP_CLIENT_SECRET_FILE": writeTestFile(t, secretDir, "bootstrap-client", strings.Repeat("c", 32)),
	}
	getenv := func(name string) string { return values[name] }

	var out bytes.Buffer
	if err := runConfigCommand([]string{"check"}, getenv, &out); err != nil {
		t.Fatalf("managed config check failed: %v", err)
	}
	if out.String() != "configuration valid\n" {
		t.Fatalf("output=%q", out.String())
	}

	out.Reset()
	if err := runConfigCommand([]string{"dump-effective"}, getenv, &out); err != nil {
		t.Fatalf("managed dump-effective failed: %v", err)
	}
	var decoded effectiveConfig
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Storage.Profile != "managed-ha" {
		t.Fatalf("effective storage profile=%q, want managed-ha", decoded.Storage.Profile)
	}
}

func TestManagedHAConfigCheckRejectsMissingIdentity(t *testing.T) {
	t.Parallel()
	secretDir := t.TempDir()
	hmacFile := writeTestFile(t, secretDir, "oauth-hmac", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32)))
	clientFile := writeTestFile(t, secretDir, "bootstrap-client", strings.Repeat("c", 32))
	for _, missing := range []string{"RHIZA_CLUSTER_NAME", "POD_NAMESPACE", "RHIZA_CLUSTER_UID", "POD_NAME", "POD_UID"} {
		t.Run(missing, func(t *testing.T) {
			values := map[string]string{
				"GOAUTHY_MANAGED_HA":                   "true",
				"RHIZA_CLUSTER_NAME":                   "goauthy-ha",
				"RHIZA_CLUSTER_UID":                    "cr-uid-001",
				"POD_NAMESPACE":                        "goauthy",
				"POD_NAME":                             "goauthy-0",
				"POD_UID":                              "pod-uid-001",
				"GOAUTHY_OAUTH_HMAC_SECRET_FILE":       hmacFile,
				"GOAUTHY_BOOTSTRAP_CLIENT_SECRET_FILE": clientFile,
			}
			delete(values, missing)
			var out bytes.Buffer
			err := runConfigCommand([]string{"check"}, func(name string) string { return values[name] }, &out)
			if err == nil || err.Error() != "managed execution identity required" {
				t.Fatalf("missing %s: err=%v", missing, err)
			}
		})
	}
}
