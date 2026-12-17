//go:build e2e

package managedha_e2e_test

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/rhiza/pkg/operator"
)

func (k *kiriK8sClusterEnv) createGuardService() {
	k.t.Helper()
	uid := strings.TrimSpace(k.kubectl("-n", k.namespace, "get", "rhizacluster/goauthy", "-o", "jsonpath={.metadata.uid}"))
	if uid == "" {
		k.t.Fatal("missing GuardOnly source UID")
	}
	service, err := os.ReadFile(filepath.Join(k.manifestDir, "client-service.yaml"))
	if err != nil {
		k.t.Fatal(err)
	}
	manifest := normalizeManifestsForNamespace(string(service), k.namespace)
	k.kubectlWithStdin(strings.ReplaceAll(manifest, "SOURCE_UID", uid), "create", "-f", "-")
}

func TestManagedHAKiriK8sEmbeddedGuardOnly(t *testing.T) {
	image := os.Getenv("GOAUTHY_E2E_GUARD_IMAGE")
	if image == "" {
		t.Skip("set GOAUTHY_E2E_GUARD_IMAGE to a preloaded or pullable digest")
	}
	if !regexp.MustCompile(`^[a-z0-9./:_-]+@sha256:[a-f0-9]{64}$`).MatchString(image) {
		t.Fatal("guarded writer requires an image digest")
	}
	k := setupKiriCluster(t, image)
	client := &http.Client{Timeout: 10 * time.Second}
	var baseline []byte
	for _, base := range k.podURLs {
		body, _ := fetchJWKS(t, client, base)
		if baseline == nil {
			baseline = body
		} else if !bytes.Equal(baseline, body) {
			t.Fatal("guarded JWKS did not converge")
		}
		resp, err := client.Get(base + "/recovery/probe?nonce=" + strings.Repeat("0", 64))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("anonymous probe status=%d", resp.StatusCode)
		}
	}
	// Only the controller may set this after authenticating all three live probes.
	for deadline := time.Now().Add(2 * time.Minute); time.Now().Before(deadline); time.Sleep(2 * time.Second) {
		stamp := k.kubectl("-n", k.namespace, "get", "service/goauthy-client", "-o", `jsonpath={.metadata.annotations.rhiza\.mrchypark\.dev/embedded-guard-armed}`)
		if strings.TrimSpace(stamp) != "" {
			verifyCertifiedScale(t, k)
			return
		}
	}
	t.Fatal("operator did not arm the embedded generation")
}

func TestEmbeddedGuardProfile(t *testing.T) {
	b, err := os.ReadFile("../../deploy/managed-ha-guard/runtime-patch.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, raw, ok := strings.Cut(string(b), "runtime.json: |")
	if !ok {
		t.Fatal("missing embedded profile")
	}
	image := "docker.io/library/goauthy@sha256:" + strings.Repeat("a", 64)
	raw = strings.NewReplacer("goauthy:e2e", image, "GUARD_ADMIN_TOKEN", strings.Repeat("b", 64), "GUARD_ARCHIVE_ROOT", "guard-test").Replace(raw)
	profile, err := operator.DecodeV1Alpha2RuntimeProfile(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !profile.EmbeddedRuntime || profile.GuardOnly == nil || profile.GuardOnly.WriterImage != image {
		t.Fatal("missing guarded embedded writer")
	}
	for _, invalid := range []string{strings.Replace(raw, image, "goauthy:latest", 1), strings.Replace(raw, "\"before-ack\"", "\"async\"", 1)} {
		if _, err := operator.DecodeV1Alpha2RuntimeProfile(strings.NewReader(invalid)); err == nil {
			t.Fatal("accepted unsafe guard profile")
		}
	}
}
