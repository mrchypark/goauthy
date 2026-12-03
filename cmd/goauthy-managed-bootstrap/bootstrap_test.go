package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrchypark/rhiza/pkg/operator"
)

type fakeKubeServer struct {
	t           *testing.T
	server      *httptest.Server
	mu          sync.Mutex
	cluster     map[string]any
	deployment  map[string]any
	replicaSet  map[string]any
	pods        []map[string]any
	secrets     map[string]map[string]any
	sa          map[string]any
	rvCounter   int
	statusPutFn func(obj map[string]any) (int, map[string]any)
}

func newFakeKubeServer(t *testing.T, ns, clusterName, clusterUID string) *fakeKubeServer {
	t.Helper()
	f := &fakeKubeServer{
		t:         t,
		rvCounter: 1,
		secrets:   make(map[string]map[string]any),
		cluster: map[string]any{
			"apiVersion": operator.V1Alpha2APIVersion,
			"kind":       "RhizaCluster",
			"metadata": map[string]any{
				"name":            clusterName,
				"namespace":       ns,
				"uid":             clusterUID,
				"resourceVersion": "1",
			},
			"spec": map[string]any{
				"logicalID":           "goauthy-managed",
				"genesisIntent":       "Create",
				"applicationProtocol": "rhiza-managed-request-append-only/v1",
				"voterCount":          3,
				"workload": map[string]any{
					"podTemplate": map[string]any{
						"spec": map[string]any{
							"containers": []map[string]any{
								{"name": "goauthy", "image": "goauthy:e2e"},
							},
						},
					},
				},
			},
		},
		sa: map[string]any{
			"apiVersion": "v1",
			"kind":       "ServiceAccount",
			"metadata": map[string]any{
				"name":      operator.V1Alpha2ManagedHostServiceAccount,
				"namespace": ns,
				"uid":       "sa-uid-1",
			},
		},
	}
	f.secrets[goauthySecretsName] = map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]any{"name": goauthySecretsName, "namespace": ns, "uid": "sec-1"},
		"data": map[string]string{
			"dev-1":                       base64.StdEncoding.EncodeToString([]byte("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY")),
			"dev-2":                       base64.StdEncoding.EncodeToString([]byte("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")),
			"oauth-hmac":                  base64.StdEncoding.EncodeToString([]byte("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY")),
			"bootstrap-client":            base64.StdEncoding.EncodeToString([]byte("secret")),
			"dcr-registration-token":      base64.StdEncoding.EncodeToString([]byte("ha-software-statement-registration-token-0123456789")),
			"api-key-bootstrap":           base64.StdEncoding.EncodeToString([]byte(`[]`)),
			"bootstrap-user-password-phc": base64.StdEncoding.EncodeToString([]byte("$argon2id$v=19$m=19456,t=2,p=1$abc$def")),
		},
	}
	f.secrets[goauthySoftwareStatementTrustName] = map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]any{"name": goauthySoftwareStatementTrustName, "namespace": ns, "uid": "sec-2"},
		"data": map[string]string{
			"trust.json": base64.StdEncoding.EncodeToString([]byte(`{"issuers":[]}`)),
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", f.handle)
	f.server = httptest.NewTLSServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeKubeServer) kubernetesClient(t *testing.T, ns string) *operator.Kubernetes {
	t.Helper()
	dir := t.TempDir()
	caDER := f.server.Certificate().Raw
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPath := filepath.Join(dir, "ca.crt")
	tokPath := filepath.Join(dir, "token")
	if err := os.WriteFile(caPath, caPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokPath, []byte("test-sa-token"), 0600); err != nil {
		t.Fatal(err)
	}
	_ = x509.NewCertPool()
	return &operator.Kubernetes{
		BaseURL:   f.server.URL,
		Namespace: ns,
		TokenFile: tokPath,
		Client:    f.server.Client(),
	}
}

func (f *fakeKubeServer) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	ns := f.cluster["metadata"].(map[string]any)["namespace"].(string)
	clusterName := f.cluster["metadata"].(map[string]any)["name"].(string)
	clusterUID := f.cluster["metadata"].(map[string]any)["uid"].(string)
	depName, _ := operator.V1Alpha2GenesisDeploymentName(clusterUID)

	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/apis/rhiza.mrchypark.dev/v1alpha2/namespaces/"+ns+"/rhizaclusters/"+clusterName:
		writeJSON(w, http.StatusOK, f.cluster)

	case r.Method == http.MethodPut && r.URL.Path == "/apis/rhiza.mrchypark.dev/v1alpha2/namespaces/"+ns+"/rhizaclusters/"+clusterName+"/status":
		var incoming map[string]any
		if err := json.NewDecoder(r.Body).Decode(&incoming); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if f.statusPutFn != nil {
			code, body := f.statusPutFn(incoming)
			writeJSON(w, code, body)
			return
		}
		f.rvCounter++
		meta := incoming["metadata"].(map[string]any)
		meta["resourceVersion"] = fmt.Sprintf("%d", f.rvCounter)
		f.cluster = incoming
		writeJSON(w, http.StatusOK, f.cluster)

	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/"+ns+"/serviceaccounts/"+operator.V1Alpha2ManagedHostServiceAccount:
		writeJSON(w, http.StatusOK, f.sa)

	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/"+ns+"/secrets/"):
		name := strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/"+ns+"/secrets/")
		sec, ok := f.secrets[name]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, sec)

	case r.Method == http.MethodPost && r.URL.Path == "/apis/apps/v1/namespaces/"+ns+"/deployments":
		if f.deployment != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		var dep map[string]any
		if err := json.NewDecoder(r.Body).Decode(&dep); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		meta := dep["metadata"].(map[string]any)
		meta["uid"] = "dep-uid-1"
		meta["resourceVersion"] = "10"
		f.deployment = dep
		f.seedPodsForDeployment(ns, depName, "dep-uid-1")
		writeJSON(w, http.StatusCreated, f.deployment)

	case r.Method == http.MethodGet && r.URL.Path == "/apis/apps/v1/namespaces/"+ns+"/deployments/"+depName:
		if f.deployment == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, f.deployment)

	case r.Method == http.MethodGet && r.URL.Path == "/apis/apps/v1/namespaces/"+ns+"/replicasets/"+depName+"-rs":
		if f.replicaSet == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, f.replicaSet)

	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/"+ns+"/pods":
		writeJSON(w, http.StatusOK, map[string]any{
			"apiVersion": "v1",
			"kind":       "PodList",
			"metadata":   map[string]any{"resourceVersion": "20"},
			"items":      f.pods,
		})

	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/"+ns+"/pods/"):
		podName := strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/"+ns+"/pods/")
		for _, p := range f.pods {
			if p["metadata"].(map[string]any)["name"] == podName {
				writeJSON(w, http.StatusOK, p)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)

	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeKubeServer) seedPodsForDeployment(ns, depName, depUID string) {
	f.replicaSet = map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "ReplicaSet",
		"metadata": map[string]any{
			"name":            depName + "-rs",
			"namespace":       ns,
			"uid":             "rs-uid-1",
			"resourceVersion": "11",
			"ownerReferences": []map[string]any{
				{"apiVersion": "apps/v1", "kind": "Deployment", "name": depName, "uid": depUID, "controller": true},
			},
		},
	}
	f.pods = nil
	for i := 0; i < 3; i++ {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			f.t.Fatal(err)
		}
		report, _ := json.Marshal(map[string]any{
			"version":   1,
			"publicKey": base64.StdEncoding.EncodeToString(pub),
		})
		f.pods = append(f.pods, map[string]any{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata": map[string]any{
				"name":            fmt.Sprintf("%s-%d", depName, i),
				"namespace":       ns,
				"uid":             fmt.Sprintf("pod-uid-%d", i),
				"resourceVersion": fmt.Sprintf("3%d", i),
				"ownerReferences": []map[string]any{
					{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": depName + "-rs", "uid": "rs-uid-1", "controller": true},
				},
			},
			"status": map[string]any{
				"phase": "Pending",
				"podIP": fmt.Sprintf("10.244.1.%d", 10+i),
				"initContainerStatuses": []map[string]any{
					{
						"name": operator.V1Alpha2PrepareIdentityContainer,
						"state": map[string]any{
							"terminated": map[string]any{
								"exitCode": 0,
								"message":  string(report),
							},
						},
					},
					{
						"name": operator.V1Alpha2AwaitBootstrapContainer,
						"state": map[string]any{
							"running": map[string]any{"startedAt": "2026-12-02T00:00:00Z"},
						},
					},
				},
				"containerStatuses": []map[string]any{
					{
						"name":         "goauthy",
						"restartCount": 0,
						"lastState":    map[string]any{},
						"state":        map[string]any{"waiting": map[string]any{"reason": "PodInitializing"}},
					},
				},
			},
		})
	}
}

func writeJSON(w http.ResponseWriter, code int, val any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(val)
}

func writeTestRuntimeProfile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "runtime.json")
	content := `{
		"ApplicationProtocol": "rhiza-managed-request-append-only/v1",
		"EvidenceFormat": "rhiza-managed-request-append-only/v1",
		"InitImage": "goauthy:e2e",
		"PeerPort": 8444,
		"ProfileSecretName": "runtime",
		"Storage": {
			"enable_reconfiguration": true,
			"admin_token": "goauthy-e2e-admin-token",
			"objstore_provider": "s3",
			"objstore_endpoint": "versity.goauthy.svc.cluster.local:9000",
			"objstore_insecure": true,
			"objstore_bucket": "rhiza",
			"objstore_prefix": "goauthy-managed",
			"objstore_region": "us-east-1",
			"objstore_access_key": "goauthy-e2e",
			"objstore_secret_key": "goauthy-e2e-versity-password",
			"objstore_durability": "before-ack"
		}
	}`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunBootstrapCommitsGenesisAndIsIdempotent(t *testing.T) {
	const (
		ns          = "goauthy"
		clusterName = "goauthy"
		clusterUID  = "cr-uid-123"
	)
	srv := newFakeKubeServer(t, ns, clusterName, clusterUID)
	kube := srv.kubernetesClient(t, ns)
	store := &operator.V1Alpha2StatusStore{Kube: kube}
	profilePath := writeTestRuntimeProfile(t)

	bucketEnsured := 0
	ensureBucket := func(_ context.Context, profile operator.V1Alpha2RuntimeProfile) error {
		bucketEnsured++
		if profile.Storage.ObjStoreBucket != "rhiza" {
			t.Fatalf("unexpected bucket %q", profile.Storage.ObjStoreBucket)
		}
		return nil
	}

	cfg := BootstrapConfig{
		Namespace:                 ns,
		ClusterName:               clusterName,
		RuntimeProfilePath:        profilePath,
		Issuer:                    "http://127.0.0.1:18080",
		ActiveMasterKeyID:         "dev-1",
		BootstrapClientID:         "goauthy-dev",
		DCRAllowedScopes:          defaultDCRAllowedScopes,
		DCRDefaultScopes:          defaultDCRDefaultScopes,
		BootstrapAllowedResources: defaultBootstrapAllowedResources,
		BootstrapPostLogoutURIs:   defaultBootstrapPostLogoutURIs,
		SigningKeyRotationPeriod:  defaultSigningKeyRotationPeriod,
		BrowserSessionIdleTimeout: defaultBrowserSessionIdleTimeout,
		Timeout:                   15 * time.Second,
	}

	if err := runBootstrap(context.Background(), kube, store, ensureBucket, cfg, nil); err != nil {
		t.Fatalf("first runBootstrap: %v", err)
	}
	if bucketEnsured != 1 {
		t.Fatalf("expected bucketEnsured=1, got %d", bucketEnsured)
	}

	// Verify Deployment contract.
	srv.mu.Lock()
	dep := srv.deployment
	srv.mu.Unlock()
	if dep == nil {
		t.Fatal("expected genesis Deployment to be created")
	}
	spec := dep["spec"].(map[string]any)
	tplSpec := spec["template"].(map[string]any)["spec"].(map[string]any)
	if tplSpec["serviceAccountName"] != operator.V1Alpha2ManagedHostServiceAccount {
		t.Fatalf("unexpected serviceAccountName %v", tplSpec["serviceAccountName"])
	}
	if tplSpec["automountServiceAccountToken"] != true {
		t.Fatalf("expected automountServiceAccountToken=true")
	}
	inits := tplSpec["initContainers"].([]any)
	if len(inits) != 2 || inits[0].(map[string]any)["name"] != operator.V1Alpha2PrepareIdentityContainer || inits[1].(map[string]any)["name"] != operator.V1Alpha2AwaitBootstrapContainer {
		t.Fatalf("unexpected initContainers order/names: %#v", inits)
	}
	if inits[0].(map[string]any)["terminationMessagePath"] != "/dev/termination-log" {
		t.Fatalf("missing terminationMessagePath on initContainers[0]")
	}
	mainC := tplSpec["containers"].([]any)[0].(map[string]any)
	envRaw, _ := json.Marshal(mainC["env"])
	if !strings.Contains(string(envRaw), `"GOAUTHY_MANAGED_HA"`) || !strings.Contains(string(envRaw), `"`+clusterUID+`"`) {
		t.Fatalf("main container env missing managed HA variables: %s", envRaw)
	}
	volRaw, _ := json.Marshal(tplSpec["volumes"])
	if !strings.Contains(string(volRaw), `"dev-1"`) || !strings.Contains(string(volRaw), `"dev-2"`) || !strings.Contains(string(volRaw), `"defaultMode":288`) {
		t.Fatalf("volumes missing dynamic master keys or 0440 defaultMode: %s", volRaw)
	}

	// Verify genesis + bootstrapPlan committed on RhizaCluster.
	ref := operator.V1Alpha2ClusterRef{Name: clusterName, Namespace: ns, UID: clusterUID}
	snap, err := store.Load(context.Background(), ref)
	if err != nil {
		t.Fatalf("store.Load: %v", err)
	}
	plan, err := snap.BootstrapPlan()
	if err != nil {
		t.Fatalf("snap.BootstrapPlan: %v", err)
	}
	if len(plan.Members) != 3 {
		t.Fatalf("expected 3 bootstrap members, got %d", len(plan.Members))
	}
	for i := 1; i < len(plan.Members); i++ {
		if plan.Members[i-1].Member.ID >= plan.Members[i].Member.ID {
			t.Fatalf("members not strictly sorted by NodeID: %+v", plan.Members)
		}
	}

	// Second invocation must exit 0 idempotently without calling ensureBucket or mutating Deployment.
	if err := runBootstrap(context.Background(), kube, store, ensureBucket, cfg, nil); err != nil {
		t.Fatalf("second (idempotent) runBootstrap: %v", err)
	}
	if bucketEnsured != 1 {
		t.Fatalf("expected idempotent run to skip ensureBucket, got %d", bucketEnsured)
	}
}

func TestCollectBootstrapMembersRejectsInvalidStates(t *testing.T) {
	const (
		ns          = "goauthy"
		clusterName = "goauthy"
		clusterUID  = "cr-uid-err"
	)
	srv := newFakeKubeServer(t, ns, clusterName, clusterUID)
	kube := srv.kubernetesClient(t, ns)
	depName, _ := operator.V1Alpha2GenesisDeploymentName(clusterUID)

	srv.mu.Lock()
	srv.deployment = map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":            depName,
			"namespace":       ns,
			"uid":             "dep-uid-1",
			"resourceVersion": "10",
			"labels": map[string]string{
				"rhiza.mrchypark.dev/cluster-uid": clusterUID,
				"rhiza.mrchypark.dev/generation":  "0",
			},
			"ownerReferences": []map[string]any{
				{"apiVersion": operator.V1Alpha2APIVersion, "kind": "RhizaCluster", "name": clusterName, "uid": clusterUID, "controller": true},
			},
		},
	}
	srv.seedPodsForDeployment(ns, depName, "dep-uid-1")
	srv.mu.Unlock()

	ref := operator.V1Alpha2ClusterRef{Name: clusterName, Namespace: ns, UID: clusterUID}
	if members, err := collectBootstrapMembers(context.Background(), kube, ref, depName, "dep-uid-1", 8444, 3); err != nil || len(members) != 3 {
		t.Fatalf("baseline collectBootstrapMembers failed: members=%d err=%v", len(members), err)
	}

	t.Run("rejects started main container", func(t *testing.T) {
		srv.mu.Lock()
		orig := srv.pods[0]["status"].(map[string]any)["containerStatuses"]
		srv.pods[0]["status"].(map[string]any)["containerStatuses"] = []map[string]any{
			{"name": "goauthy", "restartCount": 1, "state": map[string]any{"running": map[string]any{}}},
		}
		srv.mu.Unlock()
		defer func() {
			srv.mu.Lock()
			srv.pods[0]["status"].(map[string]any)["containerStatuses"] = orig
			srv.mu.Unlock()
		}()
		if _, err := collectBootstrapMembers(context.Background(), kube, ref, depName, "dep-uid-1", 8444, 3); err == nil {
			t.Fatal("expected error for started main container")
		}
	})

	t.Run("rejects wrong deployment owner", func(t *testing.T) {
		srv.mu.Lock()
		orig := srv.replicaSet["metadata"].(map[string]any)["ownerReferences"]
		srv.replicaSet["metadata"].(map[string]any)["ownerReferences"] = []map[string]any{
			{"apiVersion": "apps/v1", "kind": "Deployment", "name": depName, "uid": "other-dep-uid", "controller": true},
		}
		srv.mu.Unlock()
		defer func() {
			srv.mu.Lock()
			srv.replicaSet["metadata"].(map[string]any)["ownerReferences"] = orig
			srv.mu.Unlock()
		}()
		if _, err := collectBootstrapMembers(context.Background(), kube, ref, depName, "dep-uid-1", 8444, 3); err == nil {
			t.Fatal("expected error for wrong deployment UID")
		}
	})

	t.Run("rejects unready prepare-identity", func(t *testing.T) {
		srv.mu.Lock()
		orig := srv.pods[1]["status"].(map[string]any)["initContainerStatuses"]
		srv.pods[1]["status"].(map[string]any)["initContainerStatuses"] = []map[string]any{
			{"name": operator.V1Alpha2PrepareIdentityContainer, "state": map[string]any{"running": map[string]any{}}},
			{"name": operator.V1Alpha2AwaitBootstrapContainer, "state": map[string]any{"waiting": map[string]any{}}},
		}
		srv.mu.Unlock()
		defer func() {
			srv.mu.Lock()
			srv.pods[1]["status"].(map[string]any)["initContainerStatuses"] = orig
			srv.mu.Unlock()
		}()
		if _, err := collectBootstrapMembers(context.Background(), kube, ref, depName, "dep-uid-1", 8444, 3); err == nil {
			t.Fatal("expected error for incomplete prepare-identity")
		}
	})

	t.Run("rejects explicit null await-bootstrap-plan state", func(t *testing.T) {
		srv.mu.Lock()
		initStatuses := srv.pods[1]["status"].(map[string]any)["initContainerStatuses"].([]map[string]any)
		origState := initStatuses[1]["state"]
		initStatuses[1]["state"] = map[string]any{
			"waiting": nil,
			"running": nil,
		}
		srv.mu.Unlock()
		defer func() {
			srv.mu.Lock()
			initStatuses[1]["state"] = origState
			srv.mu.Unlock()
		}()
		if _, err := collectBootstrapMembers(context.Background(), kube, ref, depName, "dep-uid-1", 8444, 3); err == nil {
			t.Fatal("expected error for explicit null await-bootstrap-plan state")
		}
	})

	t.Run("rejects dual non-null await-bootstrap-plan state", func(t *testing.T) {
		srv.mu.Lock()
		initStatuses := srv.pods[1]["status"].(map[string]any)["initContainerStatuses"].([]map[string]any)
		origState := initStatuses[1]["state"]
		initStatuses[1]["state"] = map[string]any{
			"waiting": map[string]any{},
			"running": map[string]any{},
		}
		srv.mu.Unlock()
		defer func() {
			srv.mu.Lock()
			initStatuses[1]["state"] = origState
			srv.mu.Unlock()
		}()
		if _, err := collectBootstrapMembers(context.Background(), kube, ref, depName, "dep-uid-1", 8444, 3); err == nil {
			t.Fatal("expected error for dual non-null await-bootstrap-plan state")
		}
	})

	t.Run("accepts waiting await-bootstrap-plan state", func(t *testing.T) {
		srv.mu.Lock()
		initStatuses := srv.pods[1]["status"].(map[string]any)["initContainerStatuses"].([]map[string]any)
		origState := initStatuses[1]["state"]
		initStatuses[1]["state"] = map[string]any{
			"waiting": map[string]any{"reason": "PodInitializing"},
		}
		srv.mu.Unlock()
		defer func() {
			srv.mu.Lock()
			initStatuses[1]["state"] = origState
			srv.mu.Unlock()
		}()
		members, err := collectBootstrapMembers(context.Background(), kube, ref, depName, "dep-uid-1", 8444, 3)
		if err != nil || len(members) != 3 {
			t.Fatalf("expected 3 members for waiting await-bootstrap-plan state, got members=%d err=%v", len(members), err)
		}
	})
}

func TestInspectSecretInventoryRequiresCoreKeys(t *testing.T) {
	const ns = "goauthy"
	srv := newFakeKubeServer(t, ns, "goauthy", "cr-1")
	kube := srv.kubernetesClient(t, ns)

	inv, err := inspectSecretInventory(context.Background(), kube, ns, "dev-1")
	if err != nil {
		t.Fatalf("inspectSecretInventory: %v", err)
	}
	if !slices.Equal(inv.MasterKeys, []string{"dev-1", "dev-2"}) || !inv.HasDCRRegistrationToken || !inv.HasAPIKeyBootstrap || !inv.HasBootstrapUserPassword || !inv.HasSoftwareStatement {
		t.Fatalf("unexpected inventory: %+v", inv)
	}

	// Remove optional trust secret and verify graceful handling.
	srv.mu.Lock()
	delete(srv.secrets, goauthySoftwareStatementTrustName)
	data := srv.secrets[goauthySecretsName]["data"].(map[string]string)
	delete(data, "dev-2")
	delete(data, "dcr-registration-token")
	srv.mu.Unlock()

	inv2, err := inspectSecretInventory(context.Background(), kube, ns, "dev-1")
	if err != nil {
		t.Fatalf("inspectSecretInventory without optionals: %v", err)
	}
	if !slices.Equal(inv2.MasterKeys, []string{"dev-1"}) || inv2.HasDCRRegistrationToken || inv2.HasSoftwareStatement {
		t.Fatalf("unexpected optional inventory: %+v", inv2)
	}

	// Missing oauth-hmac must fail closed.
	srv.mu.Lock()
	delete(data, "oauth-hmac")
	srv.mu.Unlock()
	if _, err := inspectSecretInventory(context.Background(), kube, ns, "dev-1"); err == nil {
		t.Fatal("expected error when oauth-hmac missing")
	}
	_ = url.PathEscape
}
