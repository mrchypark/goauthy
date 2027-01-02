//go:build e2e

package managedha_e2e_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestKiriManagedOAuthWorkload(t *testing.T) {
	if os.Getenv("GOAUTHY_E2E_WORKLOAD") != "1" {
		t.Skip("run scripts/test-managed-oauth-kiri.sh")
	}
	if resolveKiriKubeContext() != "kiri" || resolveKiriDockerContext() != "kiri" || !regexp.MustCompile(`^docker.io/library/goauthy-workload-[a-z0-9-]+@sha256:[0-9a-f]{64}$`).MatchString(os.Getenv("GOAUTHY_E2E_GUARD_IMAGE")) {
		t.Fatal("workload test requires a disposable local kiri fixture")
	}
	k := setupKiriCluster(t, os.Getenv("GOAUTHY_E2E_GUARD_IMAGE"))
	logs := func() string {
		out := ""
		for _, pod := range k.podNames {
			out += k.kubectl("-n", k.namespace, "logs", pod, "-c", "goauthy")
		}
		return out
	}
	initial := logs()
	match := regexp.MustCompile(`KIRI_FIXTURE_GRANT ([A-Za-z0-9_-]+)`).FindStringSubmatch(initial)
	if len(match) != 2 {
		t.Fatal("no grant fixture")
	}
	grant := match[1]
	client := &http.Client{Timeout: 35 * time.Second}
	gateway := k.startHandoffGateway()
	directKeys, _ := fetchJWKS(t, client, k.podURLs[0])
	gatewayKeys, _ := fetchJWKS(t, client, gateway)
	if !bytes.Equal(directKeys, gatewayKeys) {
		t.Fatal("gateway JWKS mismatch")
	}
	form := url.Values{"grant_type": {"client_credentials"}, "resource": {"https://api.example.test/v1"}, "scope": {"goauthy.connections.use"}}
	request, err := http.NewRequest("POST", gateway+"/oidc/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	request.SetBasicAuth("fixture-worker", "local-fixture-only-never-deploy")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var token struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		Type    string `json:"token_type"`
		Error   string `json:"error"`
	}
	if err = json.NewDecoder(response.Body).Decode(&token); err != nil || response.StatusCode != 200 || token.Access == "" || token.Refresh != "" || !strings.EqualFold(token.Type, "bearer") {
		t.Fatalf("service token status %d error %s", response.StatusCode, token.Error)
	}
	deliver := func(base string) error {
		req, _ := http.NewRequest("POST", base+"/auth/v1/connection-grants/"+grant+"/credential", nil)
		req.Header.Set("Authorization", "Bearer "+token.Access)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("delivery %s returned %d", base, resp.StatusCode)
		}
		var data map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
			return err
		}
		if data["credential_version"] != float64(2) || data["access_token"] != "fixture-rotated" || data["refresh_token"] != nil || data["connection_generation"] != "fixture-generation" || data["grant_id"] != grant {
			return fmt.Errorf("invalid credential metadata")
		}
		return nil
	}
	results := make(chan error, 6)
	for i := range 6 {
		go func() { results <- deliver(k.podURLs[i%3]) }()
	}
	for range 6 {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if n := strings.Count(logs(), "KIRI_FIXTURE_REFRESH"); n != 1 {
		t.Fatalf("upstream refreshes %d, want 1", n)
	}
	if t.Failed() {
		return
	}
	t.Log("6 deliveries across 3 replicas, 1 upstream exchange, credential version 2")
	if strings.Contains(k.kubectl("-n", k.namespace, "get", "pods", "-l", "rhiza.mrchypark.dev/generation=0", "-o", "json"), "persistentVolumeClaim") {
		t.Fatal("unexpected PVC")
	}
	victim := k.podNames[0]
	k.stopPortForwards()
	k.kubectl("-n", k.namespace, "delete", "pod", victim, "--wait=true", "--timeout=180s")
	k.waitForThreeManagedPodsReady(5 * time.Minute)
	k.refreshPortForwards()
	k.waitForRepairCompleted(100 * time.Second)
	for _, base := range k.podURLs {
		if err := deliver(base); err != nil {
			t.Fatal(err)
		}
	}
	t.Log("3 deliveries after pod replacement, generation unchanged, version 2")
	if dir := os.Getenv("GOAUTHY_E2E_GALPI_DIR"); dir != "" {
		cmd := exec.CommandContext(t.Context(), "go", "test", "-count=1", "-v", "./internal/artifact", "-run", "^TestDriveGoauthyKiriWorkload$")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GALPI_TEST_WORKLOAD_LOOPBACK="+k.podURLs[0], "GALPI_TEST_WORKLOAD_GRANT="+grant)
		output, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(output), "--- PASS: TestDriveGoauthyKiriWorkload") {
			t.Fatalf("Galpi integration: %v %s", err, output)
		}
		t.Log("Galpi service token, credential delivery and Drive SDK upload/download passed with a local Drive fixture")
	}
}

func (k *kiriK8sClusterEnv) startHandoffGateway() string {
	k.t.Helper()
	manifest, err := os.ReadFile(filepath.Join(k.manifestDir, "handoff.yaml"))
	if err != nil {
		k.t.Fatal(err)
	}
	uid := func(resource string) string {
		v := strings.TrimSpace(k.kubectl("-n", k.namespace, "get", resource, "-o", "jsonpath={.metadata.uid}"))
		if v == "" {
			k.t.Fatalf("missing UID for %s", resource)
		}
		return v
	}
	rendered := strings.NewReplacer("HANDOFF_IMAGE", os.Getenv("GOAUTHY_E2E_GUARD_IMAGE"), "SOURCE_UID", uid("rhizacluster/goauthy"), "SERVICE_UID", uid("service/goauthy-client")).Replace(string(manifest))
	k.kubectlWithStdin(rendered, "-n", k.namespace, "create", "-f", "-")
	k.kubectl("-n", k.namespace, "rollout", "status", "deployment/goauthy-handoff", "--timeout=90s")
	port := k.basePort + len(k.podURLs)
	args := kubectlCmdArgs(k.kubeconfig, k.kubeContext, "-n", k.namespace, "port-forward", "--address=127.0.0.1", "service/goauthy-handoff", fmt.Sprintf("%d:8080", port))
	cmd := exec.Command("kubectl", args...)
	if err := cmd.Start(); err != nil {
		k.t.Fatal(err)
	}
	k.forwardPids = append(k.forwardPids, cmd)
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	client := http.Client{Timeout: 3 * time.Second}
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		resp, err := client.Get(base + "/.well-known/openid-configuration")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return base
			}
		}
	}
	k.t.Fatal("gateway discovery unavailable")
	return ""
}
