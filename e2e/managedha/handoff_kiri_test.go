//go:build e2e

package managedha_e2e_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestKiriLiveBlueGreen upgrades a disposable guarded source to a second digest.
// Both images must be available to the local k3s node.
func TestKiriLiveBlueGreen(t *testing.T) {
	blue, green := os.Getenv("GOAUTHY_E2E_BLUE_IMAGE"), os.Getenv("GOAUTHY_E2E_GUARD_IMAGE")
	if blue == "" {
		t.Skip("set GOAUTHY_E2E_BLUE_IMAGE to a previous writer digest")
	}
	pinned := regexp.MustCompile(`^[a-z0-9./:_-]+@sha256:[a-f0-9]{64}$`)
	if resolveKiriKubeContext() != "kiri" || resolveKiriDockerContext() != "kiri" || !pinned.MatchString(blue) || !pinned.MatchString(green) || blue == green {
		t.Fatal("requires kiri and two distinct pinned writers")
	}
	k := setupKiriCluster(t, blue)
	gateway := k.startHandoffGateway()
	client := &http.Client{Timeout: 30 * time.Second}
	keys, _ := fetchJWKS(t, client, gateway)
	svc := func(path string) string {
		return strings.TrimSpace(k.kubectl("-n", k.namespace, "get", "service/goauthy-client", "-o", "jsonpath={"+path+"}"))
	}
	for deadline := time.Now().Add(2 * time.Minute); svc(`.metadata.annotations.rhiza\.mrchypark\.dev/embedded-guard-armed`) == ""; time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			t.Fatal("blue guard not armed")
		}
	}
	const selector = `.spec.selector.rhiza\.mrchypark\.dev/cluster-uid`
	source := svc(selector)
	uid := svc(".metadata.uid")
	if source == "" || uid == "" {
		t.Fatal("missing initial selector or service UID")
	}
	register := func(n int) dcrRegistration {
		aud := fmt.Sprintf("http://127.0.0.1:%d/oidc/register", k.basePort)
		code, body := doDCRRegister(t, client, gateway, "ha-software-statement-registration-token-0123456789", fmt.Sprintf("handoff-%d", n), map[string]any{
			"redirect_uris": []string{"https://self.example.test/cb"}, "grant_types": []string{"client_credentials"}, "response_types": []string{"token"}, "token_endpoint_auth_method": "client_secret_basic", "software_statement": signSoftwareStatement(t, statementIssuer, aud, 1),
		})
		var reg dcrRegistration
		if code != 201 || json.Unmarshal(body, &reg) != nil || reg.ClientID == "" || reg.RegistrationAccessToken == "" {
			t.Fatalf("DCR write %d: HTTP %d", n, code)
		}
		return reg
	}
	reg := register(1)
	patch := fmt.Sprintf(`[{"op":"test","path":"/metadata/uid","value":%q},{"op":"test","path":"/spec/workload/podTemplate/spec/containers/0/image","value":%q},{"op":"replace","path":"/spec/workload/podTemplate/spec/containers/0/image","value":%q}]`, source, blue, green)
	k.kubectl("-n", k.namespace, "annotate", "rhizacluster/goauthy", "rhiza.mrchypark.dev/upgrade-strategy=LiveBlueGreen")
	k.kubectl("-n", k.namespace, "patch", "rhizacluster/goauthy", "--type=json", "-p", patch)
	for deadline, i := time.Now().Add(7*time.Minute), 1; time.Now().Before(deadline); i++ {
		got, _ := fetchJWKS(t, client, gateway)
		if !bytes.Equal(got, keys) {
			t.Fatal("JWKS changed across handoff")
		}
		target := svc(selector)
		if target != "" && target != source {
			if svc(".metadata.uid") != uid {
				t.Fatal("client Service replaced")
			}
			if code, _ := doDCRGet(t, client, gateway, reg.ClientID, reg.RegistrationAccessToken); code != 200 {
				t.Fatalf("read pre-upgrade DCR through green: HTTP %d", code)
			}
			register(2)
			t.Logf("stable JWKS across %d probes, previous registration readable and new registration created", i)
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatal("no green selector before deadline")
}
