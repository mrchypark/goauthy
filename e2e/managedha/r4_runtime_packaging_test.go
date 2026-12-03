//go:build e2e

package managedha_e2e_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/rhiza/pkg/managedbootstrap"
	"github.com/mrchypark/rhiza/pkg/managedsql"
	"github.com/mrchypark/rhiza/pkg/operator"
)

func prepareValidGoauthyAppEnv(t *testing.T, extra ...string) []string {
	t.Helper()
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "master-keys")
	if err := os.MkdirAll(keyDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "dev-1"), []byte("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"), 0600); err != nil {
		t.Fatal(err)
	}
	hmacFile := filepath.Join(dir, "oauth-hmac")
	if err := os.WriteFile(hmacFile, []byte("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"), 0600); err != nil {
		t.Fatal(err)
	}
	clientFile := filepath.Join(dir, "bootstrap-client")
	if err := os.WriteFile(clientFile, []byte("correct-horse-battery-staple"), 0600); err != nil {
		t.Fatal(err)
	}
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + dir,
		"GOAUTHY_LISTEN_ADDR=127.0.0.1:0",
		"GOAUTHY_ISSUER=http://127.0.0.1:8080",
		"GOAUTHY_MASTER_KEY_DIR=" + keyDir,
		"GOAUTHY_ACTIVE_MASTER_KEY_ID=dev-1",
		"GOAUTHY_OAUTH_HMAC_SECRET_FILE=" + hmacFile,
		"GOAUTHY_BOOTSTRAP_CLIENT_ID=goauthy-dev",
		"GOAUTHY_BOOTSTRAP_CLIENT_SECRET_FILE=" + clientFile,
	}
	return append(env, extra...)
}

// T1-R4-01
func TestManagedHAR4ConfigCheckAcceptsManagedHAEnv(t *testing.T) {
	bin := buildHostGoauthyBinary(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Deliberately omit GOAUTHY_RHIZA_PROFILE / GOAUTHY_RHIZA_MEMBERS so embedded
	// RhizaConfigFromEnv cannot pass unless M3 updates config_runtime.go for managed HA.
	env := prepareValidGoauthyAppEnv(t,
		"GOAUTHY_MANAGED_HA=true",
		"RHIZA_CLUSTER_NAME=goauthy-ha",
		"RHIZA_CLUSTER_UID=cr-uid-001",
		"POD_NAMESPACE=goauthy",
		"POD_NAME=goauthy-0",
		"POD_UID=pod-uid-001",
	)
	cmd := exec.CommandContext(ctx, bin, "config", "check")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("goauthy config check with GOAUTHY_MANAGED_HA=true failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "configuration valid") {
		t.Fatalf("unexpected config check output: %s", out)
	}
}

// T1-R4-02
func TestManagedHAR4MetricsEndpointNilSafeObjectStoreHandler(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	cluster := newManagedContainerCluster(t, true)
	cluster.waitAllReady(ctx)

	client := &http.Client{Timeout: 10 * time.Second}
	reqMetrics, _ := http.NewRequestWithContext(ctx, http.MethodGet, cluster.metricsURL(0)+"/metrics", nil)
	reqMetrics.Header.Set("Authorization", "Bearer "+cluster.metricsTok)
	respMetrics, err := client.Do(reqMetrics)
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	_ = respMetrics.Body.Close()
	if respMetrics.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics status=%d, want 200", respMetrics.StatusCode)
	}

	// GET /metrics/object-store must not panic when managedsql.Host exposes no Handler().
	reqObj, _ := http.NewRequestWithContext(ctx, http.MethodGet, cluster.metricsURL(0)+"/metrics/object-store", nil)
	reqObj.Header.Set("Authorization", "Bearer "+cluster.metricsTok)
	respObj, err := client.Do(reqObj)
	if err != nil {
		t.Fatalf("GET /metrics/object-store failed (possible panic/crash): %v\nlogs:\n%s", err, cluster.logs(0))
	}
	_ = respObj.Body.Close()
	if respObj.StatusCode < 200 || respObj.StatusCode >= 600 {
		t.Fatalf("unexpected /metrics/object-store status=%d", respObj.StatusCode)
	}

	// Verify /readyz remains 204 (process did not panic/exit).
	waitHTTPStatus(t, ctx, cluster.baseURL(0)+"/readyz", http.StatusNoContent, func() string { return cluster.logs(0) })
}

// T1-R4-03
func TestManagedHAR4GracefulShutdownClosesHostAndWorkers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	cluster := newManagedContainerCluster(t, false)
	cluster.waitAllReady(ctx)

	p0 := cluster.pods[0]
	stopGoauthyInContainer(t, p0)
	logs := cluster.logs(0)
	if strings.Contains(logs, "panic:") || strings.Contains(logs, "fatal error:") {
		t.Fatalf("goauthy panicked during SIGTERM shutdown:\n%s", logs)
	}

	// Restarting the same Pod with persisted /var/lib/rhiza must succeed cleanly (no lock/WAL corruption).
	cluster.startGoauthyInContainer(p0, false)
	waitHTTPStatus(t, ctx, cluster.baseURL(0)+"/readyz", http.StatusNoContent, func() string { return cluster.logs(0) })
}

// T1-R4-04
func TestManagedHAR4BackchannelUsesDynamicLocalNodeID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	cluster := newManagedContainerCluster(t, false)
	cluster.waitAllReady(ctx)

	// Replace Pod 0 (new POD_UID -> new dynamic LocalNodeID).
	newUID := "pod-uid-bc-" + randomHex(t, 4)
	cluster.replacePod(0, "goauthy-0-bc", newUID, "dev-1", false)
	cluster.waitAllReady(ctx)

	// Register a client with backchannel_logout_uri on the replacement Pod and verify
	// cmd/goauthy backchannel/managed tests pass with 0 skips.
	client := &http.Client{Timeout: 10 * time.Second}
	stmt := signSoftwareStatement(t, cluster.trustIssuer, cluster.trustAud, 1)
	code, body := doDCRRegister(t, client, cluster.baseURL(0), cluster.dcrToken, "t1-r4-04-bc", map[string]any{
		"redirect_uris":              []string{"https://self.example.test/cb"},
		"grant_types":                []string{"client_credentials"},
		"response_types":             []string{"token"},
		"token_endpoint_auth_method": "client_secret_basic",
		"backchannel_logout_uri":     "https://self.example.test/backchannel-logout",
		"software_statement":         stmt,
	})
	if code != http.StatusCreated {
		t.Fatalf("DCR register with backchannel_logout_uri status=%d body=%s", code, body)
	}

	requireGoTestPassZeroSkip(t, "./cmd/goauthy", "Managed|StartupErrorClass|Backchannel", 120*time.Second)
}

// T1-R4-05
func TestManagedHAR4DockerImageContainsRhizaHAInit(t *testing.T) {
	requireDockerAvailable(t)
	root := repoRoot(t)
	imageTag := os.Getenv("GOAUTHY_E2E_IMAGE")
	if imageTag == "" {
		imageTag = "goauthy:e2e-r4-" + randomHex(t, 4)
		t.Cleanup(func() {
			rmCtx, rmCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer rmCancel()
			_ = exec.CommandContext(rmCtx, "docker", "rmi", "-f", imageTag).Run()
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	buildCmd := exec.CommandContext(ctx, "docker", "build", "--tag", imageTag, root)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		_, buildkitSet := os.LookupEnv("DOCKER_BUILDKIT")
		if !buildkitSet && isBuildKitMetadataError(string(out)) {
			fallbackCmd := exec.CommandContext(ctx, "docker", "build", "--tag", imageTag, root)
			fallbackCmd.Env = append(os.Environ(), "DOCKER_BUILDKIT=0")
			if fallbackOut, fallbackErr := fallbackCmd.CombinedOutput(); fallbackErr != nil {
				t.Fatalf("docker build %s failed (default: %v\n%s; DOCKER_BUILDKIT=0: %v\n%s)", imageTag, err, out, fallbackErr, fallbackOut)
			}
		} else {
			t.Fatalf("docker build %s failed: %v\n%s", imageTag, err, out)
		}
	}

	// Verify /goauthy responds to `config check` failure cleanly (binary exists & executable by UID 65532).
	outGoauthy, _ := exec.CommandContext(ctx, "docker", "run", "--rm", imageTag, "config", "check").CombinedOutput()
	if strings.Contains(string(outGoauthy), "exec format error") || strings.Contains(string(outGoauthy), "no such file") {
		t.Fatalf("/goauthy unusable in image %s: %s", imageTag, outGoauthy)
	}

	// Verify /usr/local/bin/rhiza-ha-init exists and executes as UID 65532.
	cmdInit := exec.CommandContext(ctx, "docker", "run", "--rm", "--entrypoint", "/usr/local/bin/rhiza-ha-init", imageTag)
	outInit, errInit := cmdInit.CombinedOutput()
	if errInit == nil {
		t.Fatalf("expected non-zero exit for rhiza-ha-init without subcommand, got 0 (%s)", outInit)
	}
	if !strings.Contains(string(outInit), "expected prepare-identity command") {
		t.Fatalf("/usr/local/bin/rhiza-ha-init missing or invalid in image %s (err=%v): %s", imageTag, errInit, outInit)
	}
}

// T1-R4-06
func TestManagedHAR4DeploymentManifestsValidateManagedHAContract(t *testing.T) {
	manifestDir := discoverManagedHAManifestDir(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "kustomize", "build", manifestDir).CombinedOutput()
	if err != nil {
		t.Fatalf("kustomize build %s failed: %v\n%s", manifestDir, err, out)
	}
	rendered := string(out)

	requiredMarkers := []string{
		"kind: RhizaCluster",
		"applicationProtocol:",
		managedProtocolAppendOnly,
		managedDurabilityBeforeAck,
		"GOAUTHY_MANAGED_HA",
		"rhizaclusters/status",
	}
	for _, marker := range requiredMarkers {
		if !strings.Contains(rendered, marker) {
			t.Fatalf("managed HA manifests in %s missing required marker %q", manifestDir, marker)
		}
	}
	if !strings.Contains(rendered, `value: "true"`) && !strings.Contains(rendered, `value: 'true'`) && !strings.Contains(rendered, "GOAUTHY_MANAGED_HA=true") {
		t.Fatalf("managed HA manifests in %s must enable GOAUTHY_MANAGED_HA=true", manifestDir)
	}
	hasStaticDeploymentMarkers := strings.Contains(rendered, "emptyDir") &&
		strings.Contains(rendered, "rhiza-prepare-identity") &&
		strings.Contains(rendered, "rhiza-await-bootstrap-plan") &&
		strings.Contains(rendered, "/usr/local/bin/rhiza-ha-init")
	hasDynamicBootstrapperMarkers := (strings.Contains(rendered, "kind: Job") || strings.Contains(rendered, "kind: Deployment")) &&
		strings.Contains(rendered, "deployments") &&
		strings.Contains(rendered, "pods") &&
		(strings.Contains(rendered, "/usr/local/bin/rhiza-ha-init") || strings.Contains(rendered, "bootstrap") || strings.Contains(rendered, "rhiza"))
	if !hasStaticDeploymentMarkers && !hasDynamicBootstrapperMarkers {
		t.Fatalf("managed HA manifests in %s missing static Deployment markers (emptyDir, rhiza-prepare-identity, rhiza-await-bootstrap-plan, /usr/local/bin/rhiza-ha-init) and dynamic M4 bootstrapper markers", manifestDir)
	}
	if strings.Contains(rendered, "volumeClaimTemplates") || strings.Contains(rendered, "persistentVolumeClaim") {
		t.Fatalf("managed HA manifests in %s unexpectedly reference PVCs instead of emptyDir", manifestDir)
	}
}

// T2-R4-01
func TestManagedHAR4BoundaryRetiredProtocolEmptyRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := operator.ValidateV1Alpha2ApplicationProfile("", ""); err == nil {
		t.Fatal("ValidateV1Alpha2ApplicationProfile accepted empty protocol")
	}
	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, false)
	cfg := fx.configs[0]
	cfg.Plan.ApplicationProtocol = ""
	cfg.Plan.EvidenceFormat = ""
	cfg.Runtime.DataDir = t.TempDir()

	sentinel := filepath.Join(cfg.Runtime.DataDir, "qlog")
	if err := os.WriteFile(sentinel, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	h, err := managedsql.Open(ctx, cfg)
	if h != nil {
		_ = h.Close()
		t.Fatal("managedsql.Open accepted empty retired protocol")
	}
	if err == nil || !strings.Contains(err.Error(), "unsupported managed startup profile") {
		t.Fatalf("unexpected error for empty protocol: %v", err)
	}
	got, _ := os.ReadFile(sentinel)
	if string(got) != "keep" {
		t.Fatal("rejected open modified DataDir")
	}
}

// T2-R4-02
func TestManagedHAR4BoundaryRetiredProtocolSQLKVRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := operator.ValidateV1Alpha2ApplicationProfile(managedProtocolSQLKV, managedProtocolSQLKV); err == nil {
		t.Fatal("ValidateV1Alpha2ApplicationProfile accepted retired sql-kv protocol")
	}
	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, false)
	cfg := fx.configs[0]
	cfg.Plan.ApplicationProtocol = managedProtocolSQLKV
	cfg.Plan.EvidenceFormat = managedProtocolSQLKV
	cfg.Runtime.DataDir = t.TempDir()

	h, err := managedsql.Open(ctx, cfg)
	if h != nil {
		_ = h.Close()
		t.Fatal("managedsql.Open accepted retired sql-kv protocol")
	}
	if err == nil || !strings.Contains(err.Error(), "unsupported managed startup profile") {
		t.Fatalf("unexpected error for sql-kv protocol: %v", err)
	}
}

// T2-R4-03
func TestManagedHAR4BoundaryRetiredProtocolRequestV1Rejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := operator.ValidateV1Alpha2ApplicationProfile(managedProtocolRequestLegacy, managedProtocolRequestLegacy); err == nil {
		t.Fatal("ValidateV1Alpha2ApplicationProfile accepted retired non-append-only request/v1 protocol")
	}
	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, false)
	cfg := fx.configs[0]
	cfg.Plan.ApplicationProtocol = managedProtocolRequestLegacy
	cfg.Plan.EvidenceFormat = managedProtocolRequestLegacy
	cfg.Runtime.DataDir = t.TempDir()

	h, err := managedsql.Open(ctx, cfg)
	if h != nil {
		_ = h.Close()
		t.Fatal("managedsql.Open accepted retired request/v1 protocol")
	}
	if err == nil || !strings.Contains(err.Error(), "unsupported managed startup profile") {
		t.Fatalf("unexpected error for request/v1 protocol: %v", err)
	}
}

// T2-R4-04
func TestManagedHAR4BoundaryAsyncDurabilityRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, false)
	cfg := fx.configs[0]
	setString(&cfg.Runtime.ObjStoreDurability, managedDurabilityAsync)
	cfg.Runtime.DataDir = t.TempDir()

	h, err := managedsql.Open(ctx, cfg)
	if h != nil {
		_ = h.Close()
		t.Fatal("managedsql.Open accepted async durability")
	}
	if err == nil || !strings.Contains(err.Error(), "before-ack durability") {
		t.Fatalf("unexpected error for async durability: %v", err)
	}
}

// T2-R4-05
func TestManagedHAR4BoundaryMissingPodEnvOrServiceAccountFailsClosed(t *testing.T) {
	bin := buildHostGoauthyBinary(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cases := []struct {
		name  string
		extra []string
	}{
		{
			name:  "missing POD_UID",
			extra: []string{"GOAUTHY_MANAGED_HA=true", "RHIZA_CLUSTER_NAME=c", "RHIZA_CLUSTER_UID=uid", "POD_NAMESPACE=ns", "POD_NAME=p"},
		},
		{
			name:  "missing RHIZA_CLUSTER_UID",
			extra: []string{"GOAUTHY_MANAGED_HA=true", "RHIZA_CLUSTER_NAME=c", "POD_NAMESPACE=ns", "POD_NAME=p", "POD_UID=u"},
		},
		{
			name:  "missing K8s serviceaccount and profile",
			extra: []string{"GOAUTHY_MANAGED_HA=true", "RHIZA_CLUSTER_NAME=c", "RHIZA_CLUSTER_UID=uid", "POD_NAMESPACE=ns", "POD_NAME=p", "POD_UID=u"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.CommandContext(ctx, bin)
			cmd.Env = prepareValidGoauthyAppEnv(t, tc.extra...)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("expected non-zero exit for %s, got success (%s)", tc.name, out)
			}
		})
	}
	_ = rand.Reader
	_ = managedbootstrap.ConfigRequest{}
}

// T2-R4-06
func TestManagedHAR4BoundaryCRDRejectsInvalidSpecFields(t *testing.T) {
	baseCluster := func(voterCount int32, protocol string, workload map[string]any) []byte {
		doc := map[string]any{
			"apiVersion": operator.V1Alpha2APIVersion,
			"kind":       "RhizaCluster",
			"metadata": map[string]any{
				"name":      "c",
				"namespace": "ns",
				"uid":       "uid-1",
			},
			"spec": map[string]any{
				"logicalID":           "logical",
				"genesisIntent":       "Create",
				"voterCount":          voterCount,
				"applicationProtocol": protocol,
				"workload":            workload,
			},
		}
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	validWorkload := map[string]any{
		"podTemplate": map[string]any{
			"spec": map[string]any{
				"containers": []any{map[string]any{"name": "app", "image": "goauthy:e2e"}},
			},
		},
	}

	// voterCount < 3 rejected.
	if c, err := operator.DecodeV1Alpha2Cluster(baseCluster(2, managedProtocolAppendOnly, validWorkload)); err == nil {
		if vErr := operator.ValidateV1Alpha2Cluster(c); vErr == nil {
			t.Fatal("ValidateV1Alpha2Cluster accepted voterCount=2")
		}
	}

	// Unsupported protocol (rhiza-managed-request/v1) rejected by ValidateV1Alpha2Cluster;
	// retired sql-kv rejected by ValidateV1Alpha2ApplicationProfile.
	if c, err := operator.DecodeV1Alpha2Cluster(baseCluster(3, managedProtocolRequestLegacy, validWorkload)); err == nil {
		if vErr := operator.ValidateV1Alpha2Cluster(c); vErr == nil {
			t.Fatal("ValidateV1Alpha2Cluster accepted unsupported request/v1 protocol")
		}
	}
	if err := operator.ValidateV1Alpha2ApplicationProfile(managedProtocolSQLKV, managedProtocolSQLKV); err == nil {
		t.Fatal("ValidateV1Alpha2ApplicationProfile accepted retired sql-kv protocol")
	}

	// Disallowed workload volumes field rejected.
	badWorkload := map[string]any{
		"podTemplate": map[string]any{
			"spec": map[string]any{
				"containers": []any{map[string]any{"name": "app", "image": "goauthy:e2e"}},
				"volumes":    []any{map[string]any{"name": "bad"}},
			},
		},
	}
	if _, err := operator.DecodeV1Alpha2Cluster(baseCluster(3, managedProtocolAppendOnly, badWorkload)); err == nil {
		t.Fatal("DecodeV1Alpha2Cluster accepted unsupported podTemplate.spec.volumes")
	}
}
