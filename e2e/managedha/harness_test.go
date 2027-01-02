//go:build e2e

package managedha_e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	kitlog "github.com/go-kit/log"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/managedbootstrap"
	"github.com/mrchypark/rhiza/pkg/managedsql"
	"github.com/mrchypark/rhiza/pkg/network"
	"github.com/mrchypark/rhiza/pkg/node"
	"github.com/mrchypark/rhiza/pkg/operator"
	"github.com/mrchypark/rhiza/pkg/quepaxa"
	"github.com/mrchypark/rhiza/pkg/recovery"
	"github.com/thanos-io/objstore/providers/s3"
)

const (
	managedProtocolAppendOnly      = "rhiza-managed-request-append-only/v1"
	managedProtocolGraphAppendOnly = "rhiza-managed-request-graph-append-only/v1"
	managedProtocolSQLKV           = "rhiza-managed-sql-kv/v1"
	managedProtocolRequestLegacy   = "rhiza-managed-request/v1"
	managedDurabilityBeforeAck     = "before-ack"
	managedDurabilityAsync         = "async"

	defaultDockerGoImage     = "golang@sha256:205c7636d74e0ffbe3d007162df7d74f859f5a8c8322dfb9f907977686c126cf"
	defaultVersityImage      = "versity/versitygw:v1.8.0"
	defaultKiriKubeContext   = "kiri"
	defaultKiriK8sContainer  = "kiri-k8s"
	defaultKiriDockerContext = "kiri"

	retirementBasePath = "/auth/v1/master_key_retirement"
	dcrRegisterPath    = "/oidc/register"
	statementIssuer    = "https://publisher.example.test"
	statementKeyID     = "statement-1"
)

var (
	sharedTempRoot string

	hostBuildOnce sync.Once
	hostBinary    string
	hostBuildErr  error

	linuxBuildOnce sync.Once
	linuxGoauthy   string
	linuxRhizaInit string
	linuxBuildErr  error
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "goauthy-e2e-managedha-*")
	if err == nil {
		sharedTempRoot = dir
	}
	code := m.Run()
	if sharedTempRoot != "" {
		_ = os.RemoveAll(sharedTempRoot)
	}
	os.Exit(code)
}

func repoRoot(t testing.TB) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	dir := wd
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate go.mod above %s", wd)
		}
		dir = parent
	}
}

func buildHostGoauthyBinary(t testing.TB) string {
	t.Helper()
	hostBuildOnce.Do(func() {
		root := repoRoot(t)
		base := sharedTempRoot
		if base == "" {
			base = t.TempDir()
		}
		out := filepath.Join(base, "goauthy-host")
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "go", "build", "-tags=s3,gcs", "-mod=readonly", "-o", out, "./cmd/goauthy")
		cmd.Dir = root
		if output, err := cmd.CombinedOutput(); err != nil {
			hostBuildErr = fmt.Errorf("build ./cmd/goauthy: %w\n%s", err, output)
			return
		}
		hostBinary = out
	})
	if hostBuildErr != nil {
		t.Fatal(hostBuildErr)
	}
	return hostBinary
}

func buildLinuxManagedBinaries(t testing.TB) (string, string) {
	t.Helper()
	linuxBuildOnce.Do(func() {
		root := repoRoot(t)
		base := sharedTempRoot
		if base == "" {
			base = t.TempDir()
		}
		goauthyOut := filepath.Join(base, "goauthy-linux")
		initOut := filepath.Join(base, "rhiza-ha-init-linux")
		arch := runtime.GOARCH
		if arch == "" {
			arch = "arm64"
		}
		env := append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)

		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()

		cmd1 := exec.CommandContext(ctx, "go", "build", "-tags=s3,gcs", "-mod=readonly", "-o", goauthyOut, "./cmd/goauthy")
		cmd1.Dir = root
		cmd1.Env = env
		if out, err := cmd1.CombinedOutput(); err != nil {
			linuxBuildErr = fmt.Errorf("build linux ./cmd/goauthy: %w\n%s", err, out)
			return
		}

		cmd2 := exec.CommandContext(ctx, "go", "build", "-tags=s3,gcs", "-mod=readonly", "-o", initOut, "github.com/mrchypark/rhiza/cmd/rhiza-ha-init")
		cmd2.Dir = root
		cmd2.Env = env
		if out, err := cmd2.CombinedOutput(); err != nil {
			linuxBuildErr = fmt.Errorf("build linux rhiza-ha-init: %w\n%s", err, out)
			return
		}

		linuxGoauthy = goauthyOut
		linuxRhizaInit = initOut
	})
	if linuxBuildErr != nil {
		t.Fatal(linuxBuildErr)
	}
	return linuxGoauthy, linuxRhizaInit
}

func setString[T ~string](target *T, value string) {
	*target = T(value)
}

func managedClusterID(t testing.TB, crUID string, generation int64) string {
	t.Helper()
	if crUID == "" || generation < 0 {
		t.Fatalf("invalid cluster identity crUID=%q generation=%d", crUID, generation)
	}
	sum := sha256.Sum256([]byte("rhiza-managed-cluster-v1\x00" + crUID + "\x00" + strconv.FormatInt(generation, 10)))
	return fmt.Sprintf("rhiza-c-%x", sum)
}

func managedNodeID(t testing.TB, podUID string) quepaxa.NodeID {
	t.Helper()
	if podUID == "" {
		t.Fatal("empty podUID")
	}
	sum := sha256.Sum256([]byte("rhiza-managed-node-v1\x00" + podUID))
	return quepaxa.NodeID(fmt.Sprintf("rhiza-n-%x", sum))
}

func randomHex(t testing.TB, nbytes int) string {
	t.Helper()
	buf := make([]byte, nbytes)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", buf)
}

// --- S3 Wire & Fault-Injection Mock ---

type s3WireServer struct {
	server   *httptest.Server
	endpoint string

	mu      sync.Mutex
	objects map[string][]byte
	putKeys []string

	unavailable    atomic.Bool
	failAllPuts    atomic.Bool
	failFirstPut   atomic.Bool
	hideArchive    atomic.Bool
	hideBirth      atomic.Bool
	holdArchivePut atomic.Bool
	archiveEntered chan string
	archiveRelease chan struct{}
	releaseOnce    sync.Once
	dropPutSuffix  atomic.Value // string
}

func newS3WireServer(t testing.TB, listenAll bool) *s3WireServer {
	t.Helper()
	s := &s3WireServer{
		objects:        make(map[string][]byte),
		archiveEntered: make(chan string, 16),
		archiveRelease: make(chan struct{}),
	}
	handler := http.HandlerFunc(s.serveHTTP)
	srv := httptest.NewUnstartedServer(handler)
	if listenAll {
		ln, err := net.Listen("tcp4", "0.0.0.0:0")
		if err != nil {
			t.Fatalf("listen S3 on 0.0.0.0:0: %v", err)
		}
		srv.Listener = ln
	}
	srv.Start()
	s.server = srv
	s.endpoint = strings.TrimPrefix(srv.URL, "http://")
	t.Cleanup(func() {
		s.releaseArchivePut()
		srv.Close()
	})
	return s
}

func (s *s3WireServer) hostPort() string {
	_, port, err := net.SplitHostPort(s.server.Listener.Addr().String())
	if err != nil {
		return s.endpoint
	}
	return port
}

func (s *s3WireServer) releaseArchivePut() {
	s.holdArchivePut.Store(false)
	s.releaseOnce.Do(func() {
		close(s.archiveRelease)
	})
}

func (s *s3WireServer) resetArchiveGate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.holdArchivePut.Store(false)
	s.archiveEntered = make(chan string, 16)
	s.archiveRelease = make(chan struct{})
	s.releaseOnce = sync.Once{}
}

func (s *s3WireServer) putKeySnapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.putKeys)
}

func (s *s3WireServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if s.unavailable.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "<Error><Code>ServiceUnavailable</Code></Error>")
		return
	}

	// Gate archive/head.bin PUT before acquiring map lock so caller cancellation can unblock cleanly.
	if r.Method == http.MethodPut && s.holdArchivePut.Load() && strings.HasSuffix(r.URL.Path, "archive/head.bin") {
		select {
		case s.archiveEntered <- r.URL.Path:
		default:
		}
		select {
		case <-s.archiveRelease:
		case <-r.Context().Done():
			return
		}
	}

	trimmed := strings.TrimPrefix(r.URL.Path, "/")
	parts := strings.SplitN(trimmed, "/", 2)
	bucket := parts[0]
	key := ""
	if len(parts) == 2 {
		key = parts[1]
	}
	if bucket == "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}

	if r.Method == http.MethodGet && (r.URL.Query().Has("list-type") || r.URL.Query().Has("prefix")) {
		prefix := r.URL.Query().Get("prefix")
		type item struct {
			Key          string
			Size         int
			ETag         string
			LastModified string
		}
		res := struct {
			XMLName     xml.Name `xml:"ListBucketResult"`
			Name        string
			IsTruncated bool
			Contents    []item
		}{Name: bucket}
		s.mu.Lock()
		for k, b := range s.objects {
			if s.hideArchive.Load() && strings.Contains(prefix, "archive/extents") {
				continue
			}
			if strings.HasPrefix(k, prefix) {
				res.Contents = append(res.Contents, item{
					Key:          k,
					Size:         len(b),
					ETag:         fmt.Sprintf("\"%x\"", md5.Sum(b)),
					LastModified: "2026-12-01T00:00:00Z",
				})
			}
		}
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/xml")
		_ = xml.NewEncoder(w).Encode(res)
		return
	}

	if r.Method == http.MethodPut && key == "" {
		// CreateBucket
		w.WriteHeader(http.StatusOK)
		return
	}

	if r.Method == http.MethodDelete {
		s.mu.Lock()
		delete(s.objects, key)
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if r.Method == http.MethodPut {
		if s.failAllPuts.Load() || s.failFirstPut.Swap(false) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "<Error><Code>InternalError</Code></Error>")
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") {
			decoded, ok := decodeAWSChunked(body)
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			body = decoded
		}
		s.mu.Lock()
		s.putKeys = append(s.putKeys, key)
		prev, exists := s.objects[key]
		prevETag := fmt.Sprintf("\"%x\"", md5.Sum(prev))
		if r.Header.Get("If-None-Match") == "*" && exists || (r.Header.Get("If-Match") != "" && (!exists || r.Header.Get("If-Match") != prevETag)) {
			s.mu.Unlock()
			w.WriteHeader(http.StatusPreconditionFailed)
			_, _ = io.WriteString(w, "<Error><Code>PreconditionFailed</Code></Error>")
			return
		}
		s.objects[key] = body
		s.mu.Unlock()
		if suffix, _ := s.dropPutSuffix.Load().(string); suffix != "" && strings.HasSuffix(key, suffix) {
			s.dropPutSuffix.Store("")
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
		}
		w.Header().Set("ETag", fmt.Sprintf("\"%x\"", md5.Sum(body)))
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if s.hideBirth.Load() && strings.HasSuffix(key, "voters/managed-sql-initialization.json") {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "<Error><Code>NoSuchKey</Code></Error>")
		return
	}
	if s.hideArchive.Load() && strings.HasSuffix(key, "archive/head.bin") {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "<Error><Code>NoSuchKey</Code></Error>")
		return
	}

	s.mu.Lock()
	b, exists := s.objects[key]
	s.mu.Unlock()
	if !exists {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "<Error><Code>NoSuchKey</Code></Error>")
		return
	}
	etag := fmt.Sprintf("\"%x\"", md5.Sum(b))
	w.Header().Set("ETag", etag)
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
	if r.Method == http.MethodGet {
		_, _ = w.Write(b)
	}
}

func decodeAWSChunked(body []byte) ([]byte, bool) {
	var decoded []byte
	for {
		end := bytes.Index(body, []byte("\r\n"))
		if end < 0 {
			return nil, false
		}
		n, err := strconv.ParseInt(strings.SplitN(string(body[:end]), ";", 2)[0], 16, 64)
		body = body[end+2:]
		if err != nil || n < 0 || n > int64(len(body)) {
			return nil, false
		}
		if n == 0 {
			return decoded, true
		}
		decoded = append(decoded, body[:int(n)]...)
		body = body[int(n)+2:]
	}
}

// --- Kubernetes TLS API Mock ---

type kubePodRecord struct {
	Name            string
	UID             string
	IP              string
	ReplicaSetName  string
	ReplicaSetUID   string
	PrepareMessage  string
	PrepareDone     bool
	MainRunning     bool
	MainRestarted   int
	Deleting        bool
	Phase           string
	ResourceVersion string
}

type kubeAPIMock struct {
	server    *httptest.Server
	caCertPEM []byte
	tokenFile string

	namespace string
	ref       operator.V1Alpha2ClusterRef
	depName   string
	depUID    string

	mu          sync.Mutex
	clusterObj  map[string]json.RawMessage
	deployment  map[string]any
	replicaSets map[string]map[string]any
	pods        map[string]kubePodRecord
	podListRV   int
	putHook     func(next map[string]json.RawMessage) error
	unavailable atomic.Bool
}

func newKubeAPIMock(t testing.TB, ref operator.V1Alpha2ClusterRef, logicalID, protocol string, voterCount int, listenAll bool) *kubeAPIMock {
	t.Helper()
	depName, err := operator.V1Alpha2GenesisDeploymentName(ref.UID)
	if err != nil {
		t.Fatalf("genesis deployment name: %v", err)
	}
	depUID := "dep-" + ref.UID
	rsName := depName + "-rs"
	rsUID := "rs-" + ref.UID

	m := &kubeAPIMock{
		namespace:   ref.Namespace,
		ref:         ref,
		depName:     depName,
		depUID:      depUID,
		replicaSets: make(map[string]map[string]any),
		pods:        make(map[string]kubePodRecord),
		podListRV:   1,
	}

	rawCluster := map[string]any{
		"apiVersion": operator.V1Alpha2APIVersion,
		"kind":       "RhizaCluster",
		"metadata": map[string]any{
			"name":            ref.Name,
			"namespace":       ref.Namespace,
			"uid":             ref.UID,
			"resourceVersion": "1",
		},
		"spec": map[string]any{
			"logicalID":           logicalID,
			"genesisIntent":       "Create",
			"replicas":            voterCount,
			"applicationProtocol": protocol,
			"workload": map[string]any{
				"podTemplate": map[string]any{
					"spec": map[string]any{
						"containers": []any{map[string]any{"name": "goauthy", "image": "goauthy:e2e"}},
					},
				},
			},
		},
		"status": map[string]any{},
	}
	b, err := json.Marshal(rawCluster)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &m.clusterObj); err != nil {
		t.Fatal(err)
	}

	m.deployment = map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":            depName,
			"namespace":       ref.Namespace,
			"uid":             depUID,
			"resourceVersion": "1",
			"labels": map[string]string{
				"rhiza.mrchypark.dev/cluster-uid": ref.UID,
				"rhiza.mrchypark.dev/generation":  "0",
			},
			"ownerReferences": []any{map[string]any{
				"apiVersion": operator.V1Alpha2APIVersion,
				"kind":       "RhizaCluster",
				"name":       ref.Name,
				"uid":        ref.UID,
				"controller": true,
			}},
		},
	}
	m.SetReplicaSet(rsName, rsUID, depName, depUID)

	cert, caPEM := generateTestTLSCert(t)
	m.caCertPEM = caPEM

	srv := httptest.NewUnstartedServer(http.HandlerFunc(m.serveHTTP))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	if listenAll {
		ln, err := net.Listen("tcp4", "0.0.0.0:0")
		if err != nil {
			t.Fatalf("listen kube mock on 0.0.0.0:0: %v", err)
		}
		srv.Listener = ln
	}
	srv.StartTLS()
	m.server = srv
	t.Cleanup(srv.Close)

	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("e2e-sa-token"), 0600); err != nil {
		t.Fatal(err)
	}
	m.tokenFile = tokenFile
	return m
}

func generateTestTLSCert(t testing.TB) (tls.Certificate, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "kube-mock"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("0.0.0.0"), net.ParseIP("::1"), net.ParseIP("::")},
		DNSNames:              []string{"localhost", "host.docker.internal", "kubernetes.default.svc"},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return tlsCert, certPEM
}

func (m *kubeAPIMock) statusStore(t testing.TB) *operator.V1Alpha2StatusStore {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(m.caCertPEM) {
		t.Fatal("append kube CA PEM failed")
	}
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
		Timeout: 15 * time.Second,
	}
	baseURL := m.server.URL
	if port := m.hostPort(); port != "" {
		baseURL = "https://127.0.0.1:" + port
	}
	return &operator.V1Alpha2StatusStore{
		Kube: &operator.Kubernetes{
			BaseURL:   baseURL,
			Namespace: m.namespace,
			TokenFile: m.tokenFile,
			Client:    client,
		},
	}
}

func (m *kubeAPIMock) hostPort() string {
	_, port, err := net.SplitHostPort(m.server.Listener.Addr().String())
	if err != nil {
		return ""
	}
	return port
}

func (m *kubeAPIMock) SetReplicaSet(name, uid, depName, depUID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.replicaSets[name] = map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "ReplicaSet",
		"metadata": map[string]any{
			"name":            name,
			"namespace":       m.namespace,
			"uid":             uid,
			"resourceVersion": "1",
			"ownerReferences": []any{map[string]any{
				"apiVersion": "apps/v1",
				"kind":       "Deployment",
				"name":       depName,
				"uid":        depUID,
				"controller": true,
			}},
		},
	}
}

func (m *kubeAPIMock) SetPod(p kubePodRecord) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p.ReplicaSetName == "" {
		p.ReplicaSetName = m.depName + "-rs"
	}
	if p.ReplicaSetUID == "" {
		p.ReplicaSetUID = "rs-" + m.ref.UID
	}
	if p.Phase == "" {
		p.Phase = "Running"
	}
	if p.ResourceVersion == "" {
		p.ResourceVersion = "1"
	}
	m.pods[p.Name] = p
	m.podListRV++
}

func (m *kubeAPIMock) DeletePod(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.pods, name)
	m.podListRV++
}

func (m *kubeAPIMock) SetVoterCount(count int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var spec map[string]json.RawMessage
	_ = json.Unmarshal(m.clusterObj["spec"], &spec)
	spec["replicas"], _ = json.Marshal(count)
	m.clusterObj["spec"], _ = json.Marshal(spec)
	m.bumpClusterRVLocked()
}

func (m *kubeAPIMock) bumpClusterRVLocked() {
	var meta map[string]any
	_ = json.Unmarshal(m.clusterObj["metadata"], &meta)
	rv, _ := strconv.Atoi(fmt.Sprint(meta["resourceVersion"]))
	meta["resourceVersion"] = strconv.Itoa(rv + 1)
	m.clusterObj["metadata"], _ = json.Marshal(meta)
}

func (m *kubeAPIMock) podJSON(p kubePodRecord) map[string]any {
	meta := map[string]any{
		"name":            p.Name,
		"namespace":       m.namespace,
		"uid":             p.UID,
		"resourceVersion": p.ResourceVersion,
		"labels": map[string]string{
			"rhiza.mrchypark.dev/cluster-uid": m.ref.UID,
			"rhiza.mrchypark.dev/generation":  "0",
		},
		"ownerReferences": []any{map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "ReplicaSet",
			"name":       p.ReplicaSetName,
			"uid":        p.ReplicaSetUID,
			"controller": true,
		}},
	}
	if p.Deleting {
		ts := time.Now().UTC().Format(time.RFC3339)
		meta["deletionTimestamp"] = ts
	}
	var initStatuses []any
	if p.PrepareDone {
		initStatuses = append(initStatuses, map[string]any{
			"name": operator.V1Alpha2PrepareIdentityContainer,
			"state": map[string]any{
				"terminated": map[string]any{
					"exitCode": 0,
					"message":  p.PrepareMessage,
				},
			},
		})
	}
	var containerStatuses []any
	if p.MainRunning || p.MainRestarted > 0 {
		state := map[string]any{}
		if p.MainRunning {
			state["running"] = map[string]any{}
		}
		containerStatuses = append(containerStatuses, map[string]any{
			"name":         "goauthy",
			"restartCount": p.MainRestarted,
			"state":        state,
		})
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   meta,
		"status": map[string]any{
			"phase":                 p.Phase,
			"podIP":                 p.IP,
			"initContainerStatuses": initStatuses,
			"containerStatuses":     containerStatuses,
		},
	}
}

func (m *kubeAPIMock) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if m.unavailable.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	p := r.URL.Path

	if strings.HasSuffix(p, "/deployments/"+m.depName) {
		_ = json.NewEncoder(w).Encode(m.deployment)
		return
	}
	if idx := strings.Index(p, "/replicasets/"); idx >= 0 {
		name := p[idx+len("/replicasets/"):]
		rs, ok := m.replicaSets[name]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(rs)
		return
	}
	podsBase := "/api/v1/namespaces/" + m.namespace + "/pods"
	if p == podsBase {
		items := make([]any, 0, len(m.pods))
		for _, pod := range m.pods {
			items = append(items, m.podJSON(pod))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apiVersion": "v1",
			"kind":       "PodList",
			"metadata": map[string]any{
				"resourceVersion": strconv.Itoa(m.podListRV),
			},
			"items": items,
		})
		return
	}
	if strings.HasPrefix(p, podsBase+"/") {
		name := strings.TrimPrefix(p, podsBase+"/")
		pod, ok := m.pods[name]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(m.podJSON(pod))
		return
	}

	clusterPath := "/apis/rhiza.mrchypark.dev/v1alpha2/namespaces/" + m.namespace + "/rhizaclusters/" + m.ref.Name
	if p == clusterPath || p == clusterPath+"/status" {
		if r.Method == http.MethodPut {
			var next map[string]json.RawMessage
			if err := json.NewDecoder(r.Body).Decode(&next); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var oldMeta, newMeta map[string]any
			_ = json.Unmarshal(m.clusterObj["metadata"], &oldMeta)
			_ = json.Unmarshal(next["metadata"], &newMeta)
			if oldMeta["resourceVersion"] != newMeta["resourceVersion"] {
				w.WriteHeader(http.StatusConflict)
				return
			}
			if m.putHook != nil {
				if err := m.putHook(next); err != nil {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = fmt.Fprintf(w, `{"error":%q}`, err.Error())
					return
				}
			}
			rv, _ := strconv.Atoi(fmt.Sprint(oldMeta["resourceVersion"]))
			newMeta["resourceVersion"] = strconv.Itoa(rv + 1)
			next["metadata"], _ = json.Marshal(newMeta)
			m.clusterObj = next
		}
		_ = json.NewEncoder(w).Encode(m.clusterObj)
		return
	}

	w.WriteHeader(http.StatusNotFound)
}

func (m *kubeAPIMock) repairRecord(ctx context.Context, store *operator.V1Alpha2StatusStore) (*operator.V1Alpha2RepairRecord, bool, error) {
	a, err := operator.LoadV1Alpha2Admission(ctx, store, m.ref)
	if err != nil {
		return nil, false, err
	}
	r, ok := a.Repair()
	if !ok {
		return nil, false, nil
	}
	return &r, true, nil
}

// --- In-Process 3-Node Managed Cluster Fixture ---

type managedClusterFixture struct {
	s3      *s3WireServer
	kube    *kubeAPIMock
	store   *operator.V1Alpha2StatusStore
	ref     operator.V1Alpha2ClusterRef
	configs []managedsql.Config
	hosts   []*managedsql.Host
}

func newManagedClusterFixture(t *testing.T, protocol string, voterCount int, enableReconfig bool) *managedClusterFixture {
	t.Helper()
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		fx, err := openManagedClusterFixtureAttempt(t, protocol, voterCount, enableReconfig)
		if err == nil {
			return fx
		}
		lastErr = err
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
		t.Logf("retrying managedClusterFixture after UDP bind conflict: %v", err)
	}
	t.Fatalf("managedClusterFixture failed after retries: %v", lastErr)
	return nil
}

func openManagedClusterFixtureAttempt(t *testing.T, protocol string, voterCount int, enableReconfig bool) (*managedClusterFixture, error) {
	t.Helper()
	ctx := context.Background()
	s3 := newS3WireServer(t, false)
	ref := operator.V1Alpha2ClusterRef{Name: "cluster", Namespace: "ns", UID: "uid-" + randomHex(t, 4)}
	kube := newKubeAPIMock(t, ref, "logical", protocol, voterCount, false)
	store := kube.statusStore(t)

	clusterID := managedClusterID(t, ref.UID, 0)
	ns, err := node.ManagedNamespaceFor("", ref.UID, 0, "assignment", clusterID)
	if err != nil {
		return nil, err
	}

	configs := make([]managedsql.Config, voterCount)
	members := make([]quepaxa.Member, voterCount)
	sockets := make([]net.PacketConn, voterCount)
	defer func() {
		for _, c := range sockets {
			if c != nil {
				_ = c.Close()
			}
		}
	}()

	var clusterTyped managedsql.RuntimeConfig
	setString(&clusterTyped.ClusterID, clusterID)

	for i := range configs {
		podUID := fmt.Sprintf("pod-uid-%d-%s", i, ref.UID)
		podName := fmt.Sprintf("goauthy-%d", i)
		nodeID := managedNodeID(t, podUID)
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		sockets[i] = conn
		addr := conn.LocalAddr().String()
		peerToken := fmt.Sprintf("%064x", i+1)
		pub := quepaxa.PublicKey(network.PeerPublicKey(clusterTyped.ClusterID, nodeID, peerToken))
		members[i] = quepaxa.Member{ID: nodeID, PeerURL: "quic://" + addr, PublicKey: pub}

		rt := managedsql.RuntimeConfig{
			NodeID:                nodeID,
			ObjStorePrefix:        ns.ConfigPrefix,
			DataDir:               t.TempDir(),
			PeerAddr:              addr,
			PeerToken:             peerToken,
			AdminToken:            "fixture-admin-token",
			ObjStoreProvider:      "s3",
			ObjStoreEndpoint:      s3.endpoint,
			ObjStoreInsecure:      true,
			ObjStoreBucket:        "bucket",
			ObjStoreRegion:        "us-east-1",
			ObjStoreAccessKey:     "test",
			ObjStoreSecretKey:     "test",
			EnableReconfiguration: enableReconfig,
		}
		setString(&rt.ClusterID, clusterID)
		setString(&rt.ObjStoreDurability, managedDurabilityBeforeAck)
		configs[i].Runtime = rt
		configs[i].PodUID = podUID

		reportBytes, _ := json.Marshal(struct {
			Version   int             `json:"version"`
			PublicKey rhiza.PublicKey `json:"publicKey"`
		}{1, pub})
		kube.SetPod(kubePodRecord{
			Name:           podName,
			UID:            podUID,
			IP:             "127.0.0.1",
			PrepareDone:    true,
			PrepareMessage: string(reportBytes),
			MainRunning:    true,
		})
	}
	for i := range configs {
		configs[i].Runtime.Members = members
	}

	n := node.New(&configs[0].Runtime)
	source, _, err := n.PreparedStartupBindingDigestsForProtocol(protocol)
	if err != nil {
		return nil, err
	}
	digest, err := n.ManagedBootstrapPlanDigestForProtocol(source, protocol, protocol)
	if err != nil {
		return nil, err
	}
	plan, err := operator.NewV1Alpha2ApplicationInitPlan(ref, "logical", kube.depUID, "assignment", source, digest, protocol)
	if err != nil {
		return nil, err
	}
	plan.ApplicationProtocol = protocol

	bootstrap := operator.V1Alpha2BootstrapPlan{
		ClusterID:       clusterTyped.ClusterID,
		PhysicalBinding: source,
		EvidenceFormat:  protocol,
		Reconfiguration: enableReconfig,
	}
	setString(&bootstrap.Durability, managedDurabilityBeforeAck)
	for i, member := range members {
		bootstrap.Members = append(bootstrap.Members, operator.V1Alpha2BootstrapMember{
			PodUID: configs[i].PodUID,
			Member: member,
		})
	}
	if _, err := operator.InitializeV1Alpha2AuthorityWithBootstrap(ctx, store, ref, kube.depName, plan, bootstrap); err != nil {
		return nil, err
	}

	hosts := make([]*managedsql.Host, voterCount)
	for i := range hosts {
		configs[i].Store = store
		configs[i].Ref = ref
		configs[i].Plan = plan
		if err := sockets[i].Close(); err != nil {
			return nil, err
		}
		sockets[i] = nil
		h, err := managedsql.Open(ctx, configs[i])
		if h != nil {
			hosts[i] = h
		}
		if err != nil {
			for _, opened := range hosts {
				if opened != nil {
					_ = opened.Close()
				}
			}
			return nil, err
		}
	}

	fx := &managedClusterFixture{
		s3:      s3,
		kube:    kube,
		store:   store,
		ref:     ref,
		configs: configs,
		hosts:   hosts,
	}
	t.Cleanup(func() {
		for _, h := range fx.hosts {
			if h != nil {
				_ = h.Close()
			}
		}
	})
	return fx, nil
}

func (fx *managedClusterFixture) readyAll(t *testing.T, ctx context.Context) {
	t.Helper()
	for i, h := range fx.hosts {
		if h == nil {
			continue
		}
		waitHostReady(t, ctx, h, fmt.Sprintf("host[%d]", i))
	}
}

func waitHostReady(t *testing.T, ctx context.Context, h *managedsql.Host, label string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		if lastErr = h.Ready(ctx); lastErr == nil {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%s Ready canceled: %v (last=%v)", label, ctx.Err(), lastErr)
		case <-time.After(30 * time.Millisecond):
		}
	}
	t.Fatalf("%s failed to become ready: %v", label, lastErr)
}

type replacementPodFixture struct {
	PodName      string
	PodUID       string
	NodeID       quepaxa.NodeID
	PeerAddr     string
	PeerToken    string
	PublicKey    quepaxa.PublicKey
	IdentityPath string
	BootstrapOut string
	RepairOut    string
	DataDir      string
	Profile      operator.V1Alpha2RuntimeProfile
}

func (fx *managedClusterFixture) prepareReplacementPod(t *testing.T, podName, podUID string, mainRunning bool) replacementPodFixture {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	peerAddr := conn.LocalAddr().String()
	_ = conn.Close()

	_, portStr, _ := net.SplitHostPort(peerAddr)
	peerPort, _ := strconv.Atoi(portStr)
	nodeID := managedNodeID(t, podUID)
	peerToken := randomHex(t, 32)
	clusterID := fx.configs[0].Runtime.ClusterID
	pub := quepaxa.PublicKey(network.PeerPublicKey(clusterID, nodeID, peerToken))

	dir := t.TempDir()
	identityPath := filepath.Join(dir, "identity.json")
	idBytes, _ := json.Marshal(managedbootstrap.IdentityFile{
		Version:   1,
		ClusterID: string(clusterID),
		NodeID:    string(nodeID),
		Token:     peerToken,
	})
	if err := os.WriteFile(identityPath, idBytes, 0600); err != nil {
		t.Fatal(err)
	}

	reportBytes, _ := json.Marshal(struct {
		Version   int             `json:"version"`
		PublicKey rhiza.PublicKey `json:"publicKey"`
	}{1, pub})
	fx.kube.SetPod(kubePodRecord{
		Name:           podName,
		UID:            podUID,
		IP:             "127.0.0.1",
		PrepareDone:    true,
		PrepareMessage: string(reportBytes),
		MainRunning:    mainRunning,
	})

	rt := fx.configs[0].Runtime
	rt.ObjStorePrefix = ""
	profile := operator.V1Alpha2RuntimeProfile{
		ApplicationProtocol: fx.configs[0].Plan.ApplicationProtocol,
		EvidenceFormat:      fx.configs[0].Plan.EvidenceFormat,
		PeerPort:            peerPort,
		Storage:             rt,
		ProfileSecretName:   "profile-secret",
	}

	return replacementPodFixture{
		PodName:      podName,
		PodUID:       podUID,
		NodeID:       nodeID,
		PeerAddr:     peerAddr,
		PeerToken:    peerToken,
		PublicKey:    pub,
		IdentityPath: identityPath,
		BootstrapOut: filepath.Join(dir, "bootstrap.json"),
		RepairOut:    filepath.Join(dir, "repair.json"),
		DataDir:      filepath.Join(dir, "data"),
		Profile:      profile,
	}
}

func (fx *managedClusterFixture) loadReplacementConfigInTempDir(t *testing.T, ctx context.Context, cand replacementPodFixture) managedsql.Config {
	t.Helper()

	bootBytes, err := os.ReadFile(cand.BootstrapOut)
	if err != nil {
		t.Fatalf("read bootstrap handoff: %v", err)
	}
	var bootPlan operator.V1Alpha2BootstrapPlan
	if err := json.Unmarshal(bootBytes, &bootPlan); err != nil {
		t.Fatalf("decode bootstrap handoff: %v", err)
	}

	repairBytes, err := os.ReadFile(cand.RepairOut)
	if err != nil {
		t.Fatalf("read repair handoff: %v", err)
	}
	var saved managedbootstrap.RepairGateFile
	if err := json.Unmarshal(repairBytes, &saved); err != nil {
		t.Fatalf("decode repair handoff: %v", err)
	}
	if saved.Repair.PreparedHandoff == nil {
		t.Fatal("repair handoff missing PreparedHandoff")
	}

	// ManagedRuntimeConfig sets cfg.Runtime.DataDir = "/var/lib/rhiza/data" in memory only;
	// overriding DataDir before pkg/recovery preparation avoids touching /var/lib/rhiza on macOS.
	cfg, err := managedbootstrap.ManagedRuntimeConfig(ctx, fx.store.Kube, fx.ref, cand.PodUID, cand.IdentityPath, cand.Profile, bootPlan)
	if err != nil {
		t.Fatalf("ManagedRuntimeConfig: %v", err)
	}
	cfg.Runtime.DataDir = cand.DataDir // must not exist yet (os.Mkdir in PrepareReadOnlyRestoreForPolicy)
	cfg.Runtime.PeerAddr = cand.PeerAddr
	cfg.Runtime.Learner = &quepaxa.Member{
		ID:        cand.NodeID,
		PublicKey: cand.PublicKey,
		PeerURL:   "quic://" + cand.PeerAddr,
	}
	cfg.RepairOrigin = repairBytes

	physical, configDigest, err := node.New(&cfg.Runtime).PreparedStartupBindingDigestsForProtocol(cfg.Plan.ApplicationProtocol)
	if err != nil {
		t.Fatalf("PreparedStartupBindingDigestsForProtocol: %v", err)
	}
	identity := recovery.PreparedStartupIdentity{
		ClusterUID:    cfg.Ref.UID,
		Generation:    cfg.Plan.Generation,
		DeploymentUID: cfg.Plan.DeploymentUID,
		PodUID:        cand.PodUID,
		NodeID:        string(cfg.Runtime.NodeID),
		SourceBinding: physical,
		ConfigDigest:  configDigest,
	}

	bucket, err := s3.NewBucketWithConfig(kitlog.NewNopLogger(), s3.Config{
		Bucket:    cfg.Runtime.ObjStoreBucket,
		Endpoint:  cfg.Runtime.ObjStoreEndpoint,
		Region:    cfg.Runtime.ObjStoreRegion,
		Insecure:  cfg.Runtime.ObjStoreInsecure,
		AccessKey: cfg.Runtime.ObjStoreAccessKey,
		SecretKey: cfg.Runtime.ObjStoreSecretKey,
	}, "e2e-replacement", nil)
	if err != nil {
		t.Fatalf("s3.NewBucketWithConfig: %v", err)
	}
	t.Cleanup(func() { _ = bucket.Close() })

	handoff := saved.Repair.PreparedHandoff
	trusted := quepaxa.Cluster{ConfigID: 1, Members: cfg.Runtime.Members}
	const (
		requestMaterializationPolicy      = 9      // sqlpolicy.ManagedRequestMaterializationPolicy
		graphRequestMaterializationPolicy = 10     // sqlpolicy.ManagedGraphRequestMaterializationPolicy
		defaultIdempotencyWindow          = 65_536 // types.DefaultIdempotencyWindowSlots
	)
	if cfg.Plan.ApplicationProtocol == managedProtocolGraphAppendOnly {
		view, err := recovery.OpenReadOnlyViewAtHeadForApplicationProtocol(
			ctx, bucket, handoff.SourcePrefix, 1, trusted, handoff.Head,
			graphRequestMaterializationPolicy, defaultIdempotencyWindow,
			cfg.Plan.ApplicationProtocol, cfg.Runtime.EnableReconfiguration,
		)
		if err != nil {
			t.Fatalf("OpenReadOnlyViewAtHeadForApplicationProtocol: %v", err)
		}
		handoffDir := filepath.Join(t.TempDir(), "handoff")
		if err := recovery.PublishPreparedStartupForPolicy(ctx, view, handoffDir, identity, graphRequestMaterializationPolicy, defaultIdempotencyWindow); err != nil {
			t.Fatalf("PublishPreparedStartupForPolicy: %v", err)
		}
		cfg.Prepared, err = recovery.LoadPreparedStartupForApplicationProtocol(
			ctx, bucket, handoff.SourcePrefix, 1, trusted, handoffDir, cfg.Runtime.DataDir,
			identity, graphRequestMaterializationPolicy, defaultIdempotencyWindow,
			cfg.Plan.ApplicationProtocol, cfg.Runtime.EnableReconfiguration,
		)
		if err != nil {
			t.Fatalf("LoadPreparedStartupForApplicationProtocol: %v", err)
		}
		return cfg
	}

	view, err := recovery.OpenReadOnlyViewAtHeadForApplicationProtocol(
		ctx, bucket, handoff.SourcePrefix, 1, trusted, handoff.Head,
		requestMaterializationPolicy, defaultIdempotencyWindow,
		cfg.Plan.ApplicationProtocol, cfg.Runtime.EnableReconfiguration,
	)
	if err != nil {
		t.Fatalf("OpenReadOnlyViewAtHeadForApplicationProtocol: %v", err)
	}

	handoffDir := filepath.Join(t.TempDir(), "handoff") // must not exist yet
	if err := recovery.PublishPreparedStartupForPolicy(ctx, view, handoffDir, identity, requestMaterializationPolicy, defaultIdempotencyWindow); err != nil {
		t.Fatalf("PublishPreparedStartupForPolicy: %v", err)
	}
	cfg.Prepared, err = recovery.LoadPreparedStartupForApplicationProtocol(
		ctx, bucket, handoff.SourcePrefix, 1, trusted, handoffDir, cfg.Runtime.DataDir,
		identity, requestMaterializationPolicy, defaultIdempotencyWindow,
		cfg.Plan.ApplicationProtocol, cfg.Runtime.EnableReconfiguration,
	)
	if err != nil {
		t.Fatalf("LoadPreparedStartupForApplicationProtocol: %v", err)
	}
	return cfg
}

func (fx *managedClusterFixture) completeReplacementPod(t *testing.T, ctx context.Context, survivor *managedsql.Host, removedPodName string, cand replacementPodFixture) (*managedsql.Host, managedsql.Config) {
	t.Helper()
	fx.kube.DeletePod(removedPodName)
	_, portStr, _ := net.SplitHostPort(cand.PeerAddr)
	peerPort, _ := strconv.Atoi(portStr)
	obs, err := operator.ObserveV1Alpha2ManagedPods(ctx, fx.store, fx.ref, peerPort)
	if err != nil {
		t.Fatalf("ObserveV1Alpha2ManagedPods: %v", err)
	}
	var present []quepaxa.NodeID
	var req operator.V1Alpha2RepairPodRequest
	for _, o := range obs {
		present = append(present, o.Member.NodeID)
		if o.Member.PodUID == cand.PodUID {
			req = o.Member
			req.PeerURL = "quic://" + cand.PeerAddr
		}
	}
	if req.NodeID == "" {
		req = operator.V1Alpha2RepairPodRequest{
			PodName:   cand.PodName,
			PodUID:    cand.PodUID,
			NodeID:    cand.NodeID,
			PublicKey: cand.PublicKey,
			PeerURL:   "quic://" + cand.PeerAddr,
		}
		present = append(present, cand.NodeID)
	}
	plan, err := survivor.PlanVoterReplacement(ctx, req, present)
	if err != nil || plan == nil {
		t.Fatalf("PlanVoterReplacement: plan=%v err=%v", plan, err)
	}

	awaitCtx, cancelAwait := context.WithTimeout(ctx, 25*time.Second)
	defer cancelAwait()
	errCh := make(chan error, 1)
	go func() {
		err := survivor.ReplaceVoter(ctx, *plan)
		if err != nil {
			cancelAwait()
		}
		errCh <- err
	}()

	if err := managedbootstrap.AwaitBootstrapWithRepair(awaitCtx, fx.store.Kube, fx.ref, 0, cand.PodName, cand.PodUID, cand.IdentityPath, cand.BootstrapOut, cand.RepairOut); err != nil {
		select {
		case replaceErr := <-errCh:
			if replaceErr != nil {
				t.Fatalf("ReplaceVoter: %v (AwaitBootstrapWithRepair: %v)", replaceErr, err)
			}
		default:
		}
		t.Fatalf("AwaitBootstrapWithRepair: %v", err)
	}
	cfg := fx.loadReplacementConfigInTempDir(t, ctx, cand)

	newHost, err := managedsql.Open(ctx, cfg)
	if newHost != nil {
		t.Cleanup(func() { _ = newHost.Close() })
	}
	if err != nil {
		t.Fatalf("Open replacement Host: %v", err)
	}
	if replaceErr := <-errCh; replaceErr != nil {
		t.Fatalf("ReplaceVoter: %v", replaceErr)
	}
	waitHostReady(t, ctx, newHost, "replacement-"+cand.PodName)
	return newHost, cfg
}

// managedHostDB adapts *managedsql.Host to storage.Database without importing internal/managedha.
type managedHostDB struct {
	host *managedsql.Host
}

var _ storage.Database = managedHostDB{}

func (d managedHostDB) Execute(ctx context.Context, req rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	return d.host.Execute(ctx, req)
}

func (d managedHostDB) Query(ctx context.Context, req rhiza.QueryRequest) (rhiza.QueryResponse, error) {
	return d.host.Query(ctx, req)
}

func (d managedHostDB) ResolveExecute(ctx context.Context, req rhiza.ExecuteRequest) (rhiza.ResolveExecuteResult, error) {
	rec, err := d.host.RecoverRequest(ctx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: req.RequestID})
	if errors.Is(err, rhiza.ErrCommitUnknown) {
		return rhiza.ResolveExecuteResult{State: rhiza.ResolveExecuteUnknownOrExpired}, nil
	}
	if err != nil {
		return rhiza.ResolveExecuteResult{}, err
	}
	if rec.SQL == nil {
		return rhiza.ResolveExecuteResult{State: rhiza.ResolveExecuteUnknownOrExpired}, nil
	}
	receipt := rec.SQL.MutationReceipt
	return rhiza.ResolveExecuteResult{
		State:      rhiza.ResolveExecuteRetained,
		Receipt:    &receipt,
		Statements: rec.SQL.Statements,
		Durability: rhiza.ResolveExecuteDurabilityConfirmed,
	}, nil
}

// --- Containerized Linux GoAuthy Managed HA Harness ---

type managedContainerPod struct {
	cluster     *managedContainerCluster
	Name        string
	PodUID      string
	NodeID      quepaxa.NodeID
	ContainerID string
	IP          string
	HTTPPort    string
	MetricsPort string
	DataHostDir string
	RuntimeDir  string
	ActiveKeyID string
}

type managedContainerCluster struct {
	t           *testing.T
	s3          *s3WireServer
	kube        *kubeAPIMock
	store       *operator.V1Alpha2StatusStore
	ref         operator.V1Alpha2ClusterRef
	networkName string
	saDir       string
	secretsDir  string
	dcrToken    string
	apiKeyToken string
	metricsTok  string
	trustIssuer string
	trustAud    string
	pods        []*managedContainerPod
	goauthyBin  string
	initBin     string
	peerPort    int
}

func requireDockerAvailable(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", "info")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("docker daemon unavailable: %v\n%s", err, out)
	}
}

func newManagedContainerCluster(t *testing.T, withMetrics bool) *managedContainerCluster {
	t.Helper()
	requireDockerAvailable(t)
	goauthyBin, initBin := buildLinuxManagedBinaries(t)

	s3 := newS3WireServer(t, true)
	ref := operator.V1Alpha2ClusterRef{
		Name:      "goauthy-ha",
		Namespace: "goauthy",
		UID:       "cr-" + randomHex(t, 4),
	}
	kube := newKubeAPIMock(t, ref, "goauthy-logical", managedProtocolAppendOnly, 3, true)
	store := kube.statusStore(t)

	netName := "goauthy-e2e-net-" + randomHex(t, 4)
	runDocker(t, 15*time.Second, "network", "create", netName)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = exec.CommandContext(ctx, "docker", "network", "rm", netName).Run()
	})

	saDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(saDir, "namespace"), []byte(ref.Namespace), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(saDir, "ca.crt"), kube.caCertPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(saDir, "token"), []byte("e2e-sa-token"), 0600); err != nil {
		t.Fatal(err)
	}

	secretsDir := t.TempDir()
	masterKeyDir := filepath.Join(secretsDir, "master-keys")
	if err := os.MkdirAll(masterKeyDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(masterKeyDir, "dev-1"), []byte("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(masterKeyDir, "dev-2"), []byte("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secretsDir, "oauth-hmac"), []byte("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secretsDir, "bootstrap-client"), []byte("correct-horse-battery-staple"), 0600); err != nil {
		t.Fatal(err)
	}
	dcrToken := "e2e-dcr-registration-token-0123456789abcdef"
	if err := os.WriteFile(filepath.Join(secretsDir, "dcr-token"), []byte(dcrToken), 0600); err != nil {
		t.Fatal(err)
	}
	metricsTok := "e2e-metrics-bearer-token-0123456789abcdef"
	if err := os.WriteFile(filepath.Join(secretsDir, "metrics-token"), []byte(metricsTok), 0600); err != nil {
		t.Fatal(err)
	}
	apiKeyPlain := "RetirementOperatorKey0000000000000000000000000000000000000000000"
	apiKeyFile := filepath.Join(secretsDir, "api-keys.json")
	apiKeyJSON := fmt.Sprintf(`[{"name":"retirement-operator","secret":{"Plain":%q},"access":[{"group":"Secrets","access_rights":["read","create","update","delete"]}]}]`, apiKeyPlain)
	if err := os.WriteFile(apiKeyFile, []byte(apiKeyJSON), 0600); err != nil {
		t.Fatal(err)
	}

	trustAud := "http://127.0.0.1:8080/oidc/register"
	trustJSON := buildTrustConfigJSON(t, statementIssuer, trustAud, 1)
	if err := os.WriteFile(filepath.Join(secretsDir, "dcr-trust.json"), trustJSON, 0600); err != nil {
		t.Fatal(err)
	}

	c := &managedContainerCluster{
		t:           t,
		s3:          s3,
		kube:        kube,
		store:       store,
		ref:         ref,
		networkName: netName,
		saDir:       saDir,
		secretsDir:  secretsDir,
		dcrToken:    dcrToken,
		apiKeyToken: "retirement-operator$" + apiKeyPlain,
		metricsTok:  metricsTok,
		trustIssuer: statementIssuer,
		trustAud:    trustAud,
		goauthyBin:  goauthyBin,
		initBin:     initBin,
		peerPort:    8444,
	}

	runtimeDir := t.TempDir()
	var rtStorage managedsql.RuntimeConfig
	rtStorage.ObjStoreProvider = "s3"
	rtStorage.ObjStoreEndpoint = "host.docker.internal:" + s3.hostPort()
	rtStorage.ObjStoreInsecure = true
	rtStorage.ObjStoreBucket = "bucket"
	rtStorage.ObjStoreRegion = "us-east-1"
	rtStorage.ObjStoreAccessKey = "test"
	rtStorage.ObjStoreSecretKey = "test"
	rtStorage.AdminToken = "managed-admin-token"
	rtStorage.EnableReconfiguration = true
	setString(&rtStorage.ObjStoreDurability, managedDurabilityBeforeAck)
	profile := operator.V1Alpha2RuntimeProfile{
		ApplicationProtocol: managedProtocolAppendOnly,
		InitImage:           defaultDockerGoImage,
		EvidenceFormat:      managedProtocolAppendOnly,
		PeerPort:            c.peerPort,
		Storage:             rtStorage,
		ProfileSecretName:   "goauthy-managed-profile",
	}
	profileBytes, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runtimeDir, "runtime.json"), profileBytes, 0600); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 3; i++ {
		pod := c.createContainerPod(fmt.Sprintf("goauthy-%d", i), fmt.Sprintf("pod-uid-%d-%s", i, ref.UID), runtimeDir, withMetrics, "dev-1")
		c.pods = append(c.pods, pod)
		c.runPrepareIdentity(pod)
	}

	// Build initial bootstrap plan using the actual container Pod IPs and initContainer public keys.
	var bootMembers []operator.V1Alpha2BootstrapMember
	for _, p := range c.pods {
		pub := c.readPodPrepareKey(p)
		m := quepaxa.Member{
			ID:        p.NodeID,
			PeerURL:   fmt.Sprintf("quic://%s:%d", p.IP, c.peerPort),
			PublicKey: pub,
		}
		bootMembers = append(bootMembers, operator.V1Alpha2BootstrapMember{PodUID: p.PodUID, Member: m})
	}
	plan, bootstrap, err := operator.BuildV1Alpha2RuntimePlan(ref, "goauthy-logical", kube.depUID, profile, bootMembers)
	if err != nil {
		t.Fatalf("BuildV1Alpha2RuntimePlan: %v", err)
	}
	if _, err := operator.InitializeV1Alpha2AuthorityWithBootstrap(context.Background(), store, ref, kube.depName, plan, bootstrap); err != nil {
		t.Fatalf("InitializeV1Alpha2AuthorityWithBootstrap: %v", err)
	}

	for _, p := range c.pods {
		c.runAwaitBootstrapPlan(p)
	}
	for _, p := range c.pods {
		c.startGoauthyInContainer(p, withMetrics)
	}
	return c
}

func (c *managedContainerCluster) createContainerPod(podName, podUID, runtimeDir string, withMetrics bool, activeKeyID string) *managedContainerPod {
	c.t.Helper()
	dataDir := c.t.TempDir()
	_ = os.Chmod(dataDir, 0777)

	args := []string{
		"create",
		"--network", c.networkName,
		"--add-host=host.docker.internal:host-gateway",
		"-p", "127.0.0.1:0:8080",
	}
	if withMetrics {
		args = append(args, "-p", "127.0.0.1:0:9090")
	}
	args = append(args,
		"-v", c.goauthyBin+":/goauthy:ro",
		"-v", c.initBin+":/usr/local/bin/rhiza-ha-init:ro",
		"-v", runtimeDir+":/etc/rhiza/managed:ro",
		"-v", c.saDir+":/var/run/secrets/kubernetes.io/serviceaccount:ro",
		"-v", c.secretsDir+":/secrets:ro",
		"-v", dataDir+":/var/lib/rhiza",
		"--entrypoint", "/bin/sh",
		defaultDockerGoImage,
		"-c", "sleep 600",
	)
	cid := strings.TrimSpace(runDocker(c.t, 30*time.Second, args...))
	c.t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = exec.CommandContext(ctx, "docker", "rm", "-f", cid).Run()
	})
	runDocker(c.t, 15*time.Second, "start", cid)

	ip := strings.TrimSpace(runDocker(c.t, 10*time.Second, "inspect", "-f", fmt.Sprintf("{{(index .NetworkSettings.Networks %q).IPAddress}}", c.networkName), cid))
	httpPortRaw := strings.TrimSpace(runDocker(c.t, 10*time.Second, "inspect", "-f", "{{(index (index .NetworkSettings.Ports \"8080/tcp\") 0).HostPort}}", cid))
	var metricsPortRaw string
	if withMetrics {
		metricsPortRaw = strings.TrimSpace(runDocker(c.t, 10*time.Second, "inspect", "-f", "{{(index (index .NetworkSettings.Ports \"9090/tcp\") 0).HostPort}}", cid))
	}

	pod := &managedContainerPod{
		cluster:     c,
		Name:        podName,
		PodUID:      podUID,
		NodeID:      managedNodeID(c.t, podUID),
		ContainerID: cid,
		IP:          ip,
		HTTPPort:    httpPortRaw,
		MetricsPort: metricsPortRaw,
		DataHostDir: dataDir,
		RuntimeDir:  runtimeDir,
		ActiveKeyID: activeKeyID,
	}
	c.kube.SetPod(kubePodRecord{
		Name: pod.Name,
		UID:  pod.PodUID,
		IP:   pod.IP,
	})
	return pod
}

func (c *managedContainerCluster) runPrepareIdentity(p *managedContainerPod) {
	c.t.Helper()
	runDocker(c.t, 15*time.Second, "exec",
		"-e", "POD_UID="+p.PodUID,
		"-e", "POD_NAME="+p.Name,
		"-e", "POD_NAMESPACE="+c.ref.Namespace,
		"-e", "RHIZA_CLUSTER_NAME="+c.ref.Name,
		"-e", "RHIZA_CLUSTER_UID="+c.ref.UID,
		p.ContainerID,
		"/usr/local/bin/rhiza-ha-init", "prepare-identity",
		"--cr-uid", c.ref.UID,
		"--generation", "0",
		"--pod-uid", p.PodUID,
		"--identity-file", operator.V1Alpha2BootstrapIdentityPath,
		"--termination-message", "/tmp/termination-log",
	)
	msg := strings.TrimSpace(runDocker(c.t, 10*time.Second, "exec", p.ContainerID, "cat", "/tmp/termination-log"))
	c.kube.SetPod(kubePodRecord{
		Name:           p.Name,
		UID:            p.PodUID,
		IP:             p.IP,
		PrepareDone:    true,
		PrepareMessage: msg,
	})
}

func (c *managedContainerCluster) readPodPrepareKey(p *managedContainerPod) quepaxa.PublicKey {
	c.t.Helper()
	msg := strings.TrimSpace(runDocker(c.t, 10*time.Second, "exec", p.ContainerID, "cat", "/tmp/termination-log"))
	key, err := operator.DecodeV1Alpha2BootstrapReport(msg)
	if err != nil {
		c.t.Fatalf("decode prepare report %q: %v", msg, err)
	}
	return key
}

func (c *managedContainerCluster) runAwaitBootstrapPlan(p *managedContainerPod) {
	c.t.Helper()
	runDocker(c.t, 60*time.Second, "exec",
		"-e", "KUBERNETES_SERVICE_HOST=host.docker.internal",
		"-e", "KUBERNETES_SERVICE_PORT_HTTPS="+c.kube.hostPort(),
		"-e", "POD_UID="+p.PodUID,
		"-e", "POD_NAME="+p.Name,
		"-e", "POD_NAMESPACE="+c.ref.Namespace,
		"-e", "RHIZA_CLUSTER_NAME="+c.ref.Name,
		"-e", "RHIZA_CLUSTER_UID="+c.ref.UID,
		p.ContainerID,
		"/usr/local/bin/rhiza-ha-init", "await-bootstrap-plan",
		"--cr-uid", c.ref.UID,
		"--generation", "0",
		"--pod-uid", p.PodUID,
		"--identity-file", operator.V1Alpha2BootstrapIdentityPath,
	)
}

func (c *managedContainerCluster) goauthyExecArgs(p *managedContainerPod, withMetrics bool, extraEnv map[string]string, detached bool) []string {
	type envEntry struct {
		key string
		val string
	}
	entries := []envEntry{
		{"GOAUTHY_MANAGED_HA", "true"},
		{"KUBERNETES_SERVICE_HOST", "host.docker.internal"},
		{"KUBERNETES_SERVICE_PORT_HTTPS", c.kube.hostPort()},
		{"RHIZA_CLUSTER_NAME", c.ref.Name},
		{"RHIZA_CLUSTER_UID", c.ref.UID},
		{"POD_NAMESPACE", c.ref.Namespace},
		{"POD_NAME", p.Name},
		{"POD_UID", p.PodUID},
		{"GOAUTHY_LISTEN_ADDR", ":8080"},
		{"GOAUTHY_ISSUER", "http://127.0.0.1:8080"},
		{"GOAUTHY_MASTER_KEY_DIR", "/secrets/master-keys"},
		{"GOAUTHY_ACTIVE_MASTER_KEY_ID", p.ActiveKeyID},
		{"GOAUTHY_OAUTH_HMAC_SECRET_FILE", "/secrets/oauth-hmac"},
		{"GOAUTHY_BOOTSTRAP_CLIENT_ID", "goauthy-dev"},
		{"GOAUTHY_BOOTSTRAP_CLIENT_SECRET_FILE", "/secrets/bootstrap-client"},
		{"GOAUTHY_DCR_REGISTRATION_TOKEN_FILE", "/secrets/dcr-token"},
		{"GOAUTHY_DCR_SOFTWARE_STATEMENT_TRUST_FILE", "/secrets/dcr-trust.json"},
		{"GOAUTHY_API_KEY_BOOTSTRAP_FILE", "/secrets/api-keys.json"},
	}
	if withMetrics {
		entries = append(entries,
			envEntry{"GOAUTHY_METRICS_LISTEN_ADDR", ":9090"},
			envEntry{"GOAUTHY_METRICS_TOKEN_FILE", "/secrets/metrics-token"},
		)
	}
	if len(extraEnv) > 0 {
		indexByKey := make(map[string]int, len(entries))
		for i, e := range entries {
			indexByKey[e.key] = i
		}
		extraKeys := make([]string, 0, len(extraEnv))
		for k := range extraEnv {
			extraKeys = append(extraKeys, k)
		}
		slices.Sort(extraKeys)
		for _, k := range extraKeys {
			if idx, ok := indexByKey[k]; ok {
				entries[idx].val = extraEnv[k]
			} else {
				entries = append(entries, envEntry{k, extraEnv[k]})
			}
		}
	}

	args := []string{"exec"}
	if detached {
		args = append(args, "-d")
	}
	for _, e := range entries {
		args = append(args, "-e", e.key+"="+e.val)
	}
	if detached {
		args = append(args, p.ContainerID, "/bin/sh", "-c", "exec /goauthy >/tmp/goauthy.log 2>&1")
	} else {
		args = append(args, p.ContainerID, "/goauthy")
	}
	return args
}

func (c *managedContainerCluster) startGoauthyInContainer(p *managedContainerPod, withMetrics bool) {
	c.t.Helper()
	args := c.goauthyExecArgs(p, withMetrics, nil, true)
	runDocker(c.t, 15*time.Second, args...)
	msg := strings.TrimSpace(runDocker(c.t, 10*time.Second, "exec", p.ContainerID, "cat", "/tmp/termination-log"))
	c.kube.SetPod(kubePodRecord{
		Name:           p.Name,
		UID:            p.PodUID,
		IP:             p.IP,
		PrepareDone:    true,
		PrepareMessage: msg,
		MainRunning:    true,
	})
}

func runGoauthyExpectNonZeroInContainer(t *testing.T, p *managedContainerPod, extraEnv map[string]string, timeout time.Duration) string {
	t.Helper()
	if p == nil || p.cluster == nil {
		t.Fatal("managedContainerPod missing cluster reference")
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	args := p.cluster.goauthyExecArgs(p, p.MetricsPort != "", extraEnv, false)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		killCtx, killCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = exec.CommandContext(killCtx, "docker", "exec", p.ContainerID, "pkill", "-KILL", "goauthy").Run()
		killCancel()
		t.Fatalf("timeout after %s waiting for /goauthy in container %s (%s) to exit non-zero: %v\noutput:\n%s", timeout, p.Name, p.ContainerID, err, out)
	}
	if err == nil {
		t.Fatalf("expected /goauthy in container %s (%s) to exit non-zero, but exited 0\noutput:\n%s", p.Name, p.ContainerID, out)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() == 0 {
		t.Fatalf("docker exec /goauthy in container %s (%s) failed unexpectedly: %v\noutput:\n%s", p.Name, p.ContainerID, err, out)
	}
	if code := exitErr.ExitCode(); code == 125 || code == 126 || code == 127 {
		t.Fatalf("docker exec invocation error (%d) for /goauthy in container %s (%s): %v\noutput:\n%s", code, p.Name, p.ContainerID, err, out)
	}
	return string(out)
}

func stopGoauthyInContainer(t *testing.T, p *managedContainerPod) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	out, err := exec.CommandContext(ctx, "docker", "exec", p.ContainerID, "pkill", "-TERM", "goauthy").CombinedOutput()
	cancel()
	if err != nil {
		// If process already exited, verify via pgrep before failing.
		chkCtx, chkCancel := context.WithTimeout(context.Background(), 5*time.Second)
		chkErr := exec.CommandContext(chkCtx, "docker", "exec", p.ContainerID, "pgrep", "-x", "goauthy").Run()
		chkCancel()
		if chkErr == nil {
			t.Fatalf("docker exec %s pkill -TERM goauthy failed while process still running: %v\n%s", p.ContainerID, err, out)
		}
	}
	waitGoauthyExitedInContainer(t, p, 25*time.Second)
}

func goauthyExitedInContainer(p *managedContainerPod) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	err := exec.CommandContext(ctx, "docker", "exec", p.ContainerID, "pgrep", "-x", "goauthy").Run()
	cancel()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return true
		}
		// Fallback check using ps if pgrep returned non-1 error.
		psCtx, psCancel := context.WithTimeout(context.Background(), 5*time.Second)
		psOut, psErr := exec.CommandContext(psCtx, "docker", "exec", p.ContainerID, "ps", "-eo", "comm").CombinedOutput()
		psCancel()
		if psErr == nil && !strings.Contains(string(psOut), "goauthy") {
			return true
		}
	}
	return false
}

func waitGoauthyExitedInContainer(t *testing.T, p *managedContainerPod, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if goauthyExitedInContainer(p) {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("timeout after %s waiting for goauthy to exit in container %s (%s)", timeout, p.Name, p.ContainerID)
}

func waitGoauthyExitedWithLogInContainer(t *testing.T, p *managedContainerPod, wantSubstr string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastLogs string
	for time.Now().Before(deadline) {
		exited := goauthyExitedInContainer(p)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, _ := exec.CommandContext(ctx, "docker", "exec", p.ContainerID, "cat", "/tmp/goauthy.log").CombinedOutput()
		cancel()
		lastLogs = string(out)
		if exited && strings.Contains(lastLogs, wantSubstr) {
			return lastLogs
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("timeout after %s waiting for goauthy in container %s (%s) to exit with log %q\nlogs:\n%s",
		timeout, p.Name, p.ContainerID, wantSubstr, lastLogs)
	return ""
}

func (c *managedContainerCluster) waitRepairCompleted(ctx context.Context, newNodeID, oldNodeID rhiza.NodeID) {
	c.t.Helper()
	for {
		rec, ok, err := c.kube.repairRecord(ctx, c.store)
		if err == nil && ok && rec.State == "Completed" && rec.Completion != nil &&
			slices.Contains(rec.Completion.FinalVoterIDs, newNodeID) &&
			!slices.Contains(rec.Completion.FinalVoterIDs, oldNodeID) {
			return
		}
		select {
		case <-ctx.Done():
			c.t.Fatalf("timeout waiting for consensus repair completion (+%s -%s): ok=%t rec=%+v err=%v",
				newNodeID, oldNodeID, ok, rec, err)
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func (c *managedContainerCluster) baseURL(index int) string {
	return "http://127.0.0.1:" + c.pods[index].HTTPPort
}

func (c *managedContainerCluster) metricsURL(index int) string {
	return "http://127.0.0.1:" + c.pods[index].MetricsPort
}

func (c *managedContainerCluster) logs(index int) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "docker", "exec", c.pods[index].ContainerID, "cat", "/tmp/goauthy.log").CombinedOutput()
	return string(out)
}

func (c *managedContainerCluster) waitAllReady(ctx context.Context) {
	c.t.Helper()
	for i := range c.pods {
		pod := c.pods[i]
		client := &http.Client{Timeout: 2 * time.Second}
		endpoint := c.baseURL(i) + "/readyz"
		started := time.Now()
		var lastCode int
		var lastErr error
		for {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
			resp, err := client.Do(req)
			if err == nil {
				lastCode = resp.StatusCode
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusNoContent {
					break
				}
				lastErr = nil
			} else {
				lastErr = err
				if time.Since(started) > 3*time.Second {
					chkCtx, chkCancel := context.WithTimeout(ctx, 5*time.Second)
					pgErr := exec.CommandContext(chkCtx, "docker", "exec", pod.ContainerID, "pgrep", "-x", "goauthy").Run()
					chkCancel()
					var exitErr *exec.ExitError
					if errors.As(pgErr, &exitErr) && exitErr.ExitCode() == 1 {
						c.t.Fatalf("goauthy exited prematurely in container %s (%s) while waiting for %s (lastErr=%v)\nlogs:\n%s",
							pod.Name, pod.ContainerID, endpoint, lastErr, c.logs(i))
					}
				}
			}
			select {
			case <-ctx.Done():
				c.t.Fatalf("timeout waiting for %s status=204 (lastCode=%d lastErr=%v)\nlogs:\n%s",
					endpoint, lastCode, lastErr, c.logs(i))
			case <-time.After(150 * time.Millisecond):
			}
		}
	}
}

func (c *managedContainerCluster) replacePod(index int, newName, newUID, activeKeyID string, withMetrics bool) {
	c.t.Helper()
	oldPod := c.pods[index]
	c.kube.DeletePod(oldPod.Name)
	runDocker(c.t, 15*time.Second, "rm", "-f", oldPod.ContainerID)

	newPod := c.createContainerPod(newName, newUID, oldPod.RuntimeDir, withMetrics, activeKeyID)
	c.pods[index] = newPod
	c.runPrepareIdentity(newPod)
	c.runAwaitBootstrapPlan(newPod)
	c.startGoauthyInContainer(newPod, withMetrics)
}

func runDocker(t *testing.T, timeout time.Duration, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s failed: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// --- HTTP, JWKS, DCR, Master-Key Retirement, and Subprocess Helpers ---

func waitHTTPStatus(t *testing.T, ctx context.Context, endpoint string, want int, diag func() string) {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second}
	var lastCode int
	var lastErr error
	for {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		resp, err := client.Do(req)
		if err == nil {
			lastCode = resp.StatusCode
			_ = resp.Body.Close()
			if resp.StatusCode == want {
				return
			}
			lastErr = nil
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			extra := ""
			if diag != nil {
				extra = "\nlogs:\n" + diag()
			}
			t.Fatalf("timeout waiting for %s status=%d (lastCode=%d lastErr=%v)%s", endpoint, want, lastCode, lastErr, extra)
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func fetchJWKS(t *testing.T, client *http.Client, baseURL string) ([]byte, jose.JSONWebKeySet) {
	t.Helper()
	resp, err := client.Get(strings.TrimRight(baseURL, "/") + "/oidc/jwks.json")
	if err != nil {
		t.Fatalf("GET /oidc/jwks.json: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /oidc/jwks.json status=%d body=%s", resp.StatusCode, body)
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(body, &set); err != nil || len(set.Keys) == 0 {
		t.Fatalf("invalid JWKS payload %s: %v", body, err)
	}
	return body, set
}

func buildTrustConfigJSON(t *testing.T, issuer, audience string, seedByte byte) []byte {
	t.Helper()
	pub := ed25519KeyFromSeedByte(seedByte).Public().(ed25519.PublicKey)
	jwk := jose.JSONWebKey{Key: pub, KeyID: statementKeyID, Algorithm: string(jose.EdDSA), Use: "sig"}
	cfg := map[string]any{
		"issuers": []any{
			map[string]any{
				"issuer":   issuer,
				"audience": audience,
				"jwks":     jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}},
			},
		},
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ed25519KeyFromSeedByte(seedByte byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = seedByte + byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func signSoftwareStatement(t *testing.T, issuer, audience string, seedByte byte) string {
	t.Helper()
	priv := ed25519KeyFromSeedByte(seedByte)
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.EdDSA, Key: jose.JSONWebKey{Key: priv, KeyID: statementKeyID}},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{
		"iss":                        issuer,
		"aud":                        audience,
		"iat":                        int64(1700000000),
		"exp":                        int64(4102444800),
		"software_id":                "managed-ha-e2e-v1",
		"client_name":                "Managed HA E2E Client",
		"client_uri":                 "https://attested.example.test",
		"contacts":                   []string{"security@attested.example.test"},
		"redirect_uris":              []string{"https://attested.example.test/callback"},
		"grant_types":                []string{"authorization_code"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	}
	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func corruptJWTSignature(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(parts[2]) == 0 {
		return token + "corrupt"
	}
	b := []byte(parts[2])
	if b[0] == 'A' {
		b[0] = 'B'
	} else {
		b[0] = 'A'
	}
	parts[2] = string(b)
	return strings.Join(parts, ".")
}

type dcrRegistration struct {
	ClientID                string   `json:"client_id"`
	RegistrationAccessToken string   `json:"registration_access_token"`
	RegistrationClientURI   string   `json:"registration_client_uri"`
	ClientName              string   `json:"client_name"`
	SoftwareStatement       string   `json:"software_statement"`
	RedirectURIs            []string `json:"redirect_uris"`
}

func doDCRRegister(t *testing.T, client *http.Client, baseURL, bearer, idempKey string, body map[string]any) (int, []byte) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(baseURL, "/")+dcrRegisterPath, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	req.Header.Set("Content-Type", "application/json")
	if idempKey != "" {
		req.Header.Set("Idempotency-Key", idempKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", dcrRegisterPath, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, out
}

func doDCRGet(t *testing.T, client *http.Client, baseURL, clientID, regToken string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(baseURL, "/")+dcrRegisterPath+"/"+clientID, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+regToken)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s/%s: %v", dcrRegisterPath, clientID, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, out
}

type retirementBarrierJSON struct {
	Epoch            int64    `json:"epoch"`
	OldKeyID         string   `json:"old_key_id"`
	ReplacementKeyID string   `json:"replacement_key_id"`
	Membership       []string `json:"membership"`
	MembershipDigest string   `json:"membership_digest"`
	State            string   `json:"state"`
	Attestations     []struct {
		NodeID              string `json:"node_id"`
		BootID              string `json:"boot_id"`
		ActiveKeyID         string `json:"active_key_id"`
		AttestationSequence int64  `json:"attestation_sequence"`
		Status              struct {
			OldReferences       int64 `json:"old_references"`
			NonActiveReferences int64 `json:"non_active_references"`
			LegacyReferences    int64 `json:"legacy_references"`
			TamperReferences    int64 `json:"tamper_references"`
		} `json:"status"`
	} `json:"attestations"`
}

func doRetirementGet(t *testing.T, client *http.Client, baseURL, apiKey string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(baseURL, "/")+retirementBasePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "API-Key "+apiKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", retirementBasePath, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, out
}

func doRetirementPost(t *testing.T, client *http.Client, baseURL, action, apiKey string, payload map[string]any) (int, []byte) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(baseURL, "/")+retirementBasePath+"/"+action, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "API-Key "+apiKey)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s/%s: %v", retirementBasePath, action, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, out
}

type goTestJSONSummary struct {
	Passed   int
	Failed   int
	Skipped  int
	ExitCode int
	Raw      string
}

func runGoTestJSON(t *testing.T, pkg, runPattern string, timeout time.Duration) goTestJSONSummary {
	t.Helper()
	root := repoRoot(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout+30*time.Second)
	defer cancel()
	args := []string{"test", "-json", "-tags=s3,gcs", "-mod=readonly", "-count=1", pkg}
	if runPattern != "" {
		args = append(args, "-run", runPattern)
	}
	args = append(args, "-timeout", timeout.String())
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	summary := goTestJSONSummary{Raw: string(out)}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			summary.ExitCode = exitErr.ExitCode()
		} else {
			summary.ExitCode = 1
		}
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		var ev struct {
			Action string `json:"Action"`
			Test   string `json:"Test"`
		}
		if json.Unmarshal(scanner.Bytes(), &ev) != nil || ev.Test == "" {
			continue
		}
		switch ev.Action {
		case "pass":
			summary.Passed++
		case "fail":
			summary.Failed++
		case "skip":
			summary.Skipped++
		}
	}
	return summary
}

func requireGoTestPassZeroSkip(t *testing.T, pkg, runPattern string, timeout time.Duration) {
	t.Helper()
	sum := runGoTestJSON(t, pkg, runPattern, timeout)
	if sum.ExitCode != 0 || sum.Failed != 0 || sum.Skipped != 0 || sum.Passed == 0 {
		t.Fatalf("go test %s -run %q failed: exit=%d passed=%d failed=%d skipped=%d\noutput:\n%s",
			pkg, runPattern, sum.ExitCode, sum.Passed, sum.Failed, sum.Skipped, sum.Raw)
	}
}

// --- Manifest Discovery (no fake manifests created) ---

func discoverManagedHAManifestDir(t *testing.T) string {
	t.Helper()
	root := repoRoot(t)
	if explicit := strings.TrimSpace(os.Getenv("GOAUTHY_MANAGED_HA_MANIFEST_DIR")); explicit != "" {
		abs := explicit
		if !filepath.IsAbs(abs) {
			abs = filepath.Join(root, abs)
		}
		if _, err := os.Stat(abs); err != nil {
			t.Fatalf("GOAUTHY_MANAGED_HA_MANIFEST_DIR %q not found: %v", abs, err)
		}
		return abs
	}
	deployDir := filepath.Join(root, "deploy")
	entries, err := os.ReadDir(deployDir)
	if err != nil {
		t.Fatalf("read deploy/: %v", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		cand := filepath.Join(deployDir, entry.Name())
		if _, err := os.Stat(filepath.Join(cand, "kustomization.yaml")); err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		out, err := exec.CommandContext(ctx, "kustomize", "build", cand).CombinedOutput()
		cancel()
		if err != nil {
			continue
		}
		rendered := string(out)
		if strings.Contains(rendered, "kind: RhizaCluster") && strings.Contains(rendered, managedProtocolAppendOnly) {
			return cand
		}
	}
	t.Fatalf("no managed HA kustomize directory found under %s (expected kind: RhizaCluster with applicationProtocol: %s; M4 manifests not yet present)", deployDir, managedProtocolAppendOnly)
	return ""
}
