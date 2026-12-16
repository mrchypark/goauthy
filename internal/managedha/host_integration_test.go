package managedha

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	kitlog "github.com/go-kit/log"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/managedbootstrap"
	"github.com/mrchypark/rhiza/pkg/managedruntime"
	"github.com/mrchypark/rhiza/pkg/managedsql"
	"github.com/mrchypark/rhiza/pkg/network"
	"github.com/mrchypark/rhiza/pkg/node"
	"github.com/mrchypark/rhiza/pkg/operator"
	"github.com/mrchypark/rhiza/pkg/quepaxa"
	"github.com/mrchypark/rhiza/pkg/recovery"
	"github.com/thanos-io/objstore/providers/s3"
)

type s3FaultController struct {
	putArmed   atomic.Bool
	mu         sync.Mutex
	putSuffix  string
	putEntered chan string
	putRelease chan struct{}
}

func (c *s3FaultController) arm(suffix string) (<-chan string, func()) {
	c.mu.Lock()
	c.putSuffix = suffix
	entered := make(chan string, 16)
	releaseCh := make(chan struct{})
	c.putEntered = entered
	c.putRelease = releaseCh
	c.mu.Unlock()
	c.putArmed.Store(true)
	var once sync.Once
	return entered, func() {
		c.putArmed.Store(false)
		once.Do(func() { close(releaseCh) })
	}
}

func (c *s3FaultController) maybeBlockPut(r *http.Request, key string) bool {
	if c == nil || r.Method != http.MethodPut || !c.putArmed.Load() {
		return true
	}
	c.mu.Lock()
	suffix := c.putSuffix
	entered := c.putEntered
	releaseCh := c.putRelease
	c.mu.Unlock()
	if suffix == "" || !strings.HasSuffix(key, suffix) || releaseCh == nil {
		return true
	}
	if entered != nil {
		select {
		case entered <- key:
		default:
		}
	}
	select {
	case <-releaseCh:
		return true
	case <-r.Context().Done():
		return false
	}
}

// hostFixtureStore is an in-memory S3 wire fixture, scoped to this test.
func hostFixtureStore(t *testing.T) *httptest.Server {
	s, _ := hostFixtureStoreWithFault(t)
	return s
}

func hostFixtureStoreWithFault(t *testing.T) (*httptest.Server, *s3FaultController) {
	t.Helper()
	var mu sync.Mutex
	objects := map[string][]byte{}
	fault := &s3FaultController{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/bucket" && !strings.HasPrefix(r.URL.Path, "/bucket/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPut {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		key := strings.TrimPrefix(r.URL.Path, "/bucket/")
		if !fault.maybeBlockPut(r, key) {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodGet && (r.URL.Query().Has("list-type") || r.URL.Query().Has("prefix")) {
			type item struct {
				Key          string
				Size         int
				ETag         string
				LastModified string
			}
			v := struct {
				XMLName     xml.Name `xml:"ListBucketResult"`
				Name        string
				IsTruncated bool
				Contents    []item
			}{Name: "bucket"}
			for k, b := range objects {
				if strings.HasPrefix(k, r.URL.Query().Get("prefix")) {
					v.Contents = append(v.Contents, item{k, len(b), fmt.Sprintf("\"%x\"", md5.Sum(b)), "2026-01-01T00:00:00Z"})
				}
			}
			w.Header().Set("Content-Type", "application/xml")
			_ = xml.NewEncoder(w).Encode(v)
			return
		}
		b, exists := objects[key]
		etag := fmt.Sprintf("\"%x\"", md5.Sum(b))
		if r.Method == http.MethodPut {
			if r.Header.Get("If-None-Match") == "*" && exists || r.Header.Get("If-Match") != "" && (!exists || r.Header.Get("If-Match") != etag) {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(400)
				return
			}
			if strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") {
				var decoded []byte
				for {
					end := strings.Index(string(body), "\r\n")
					if end < 0 {
						w.WriteHeader(400)
						return
					}
					n, err := strconv.ParseInt(strings.SplitN(string(body[:end]), ";", 2)[0], 16, 64)
					body = body[end+2:]
					if err != nil || n < 0 || n > int64(len(body)) {
						w.WriteHeader(400)
						return
					}
					if n == 0 {
						break
					}
					decoded = append(decoded, body[:int(n)]...)
					body = body[int(n)+2:]
				}
				body = decoded
			}
			objects[key] = body
			w.Header().Set("ETag", fmt.Sprintf("\"%x\"", md5.Sum(body)))
			return
		}
		if !exists {
			w.WriteHeader(404)
			_, _ = io.WriteString(w, "<Error><Code>NoSuchKey</Code></Error>")
			return
		}
		w.Header().Set("ETag", etag)
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
		if r.Method == http.MethodGet {
			_, _ = w.Write(b)
		}
	}))
	t.Cleanup(s.Close)
	return s, fault
}

func hostFixture(t *testing.T, protocol string) []*managedsql.Host {
	return hostFixtureWithOpenHook(t, protocol, nil)
}

func hostFixtureWithConfig(t *testing.T, protocol string) ([]*managedsql.Host, []managedsql.Config, *s3FaultController) {
	t.Helper()
	for attempt := 0; attempt < 3; attempt++ {
		hosts, configs, fault, err := hostFixtureAttempt(t, protocol, nil)
		if err == nil {
			return hosts, configs, fault
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
		t.Logf("retrying fixture after UDP bind conflict: %v", err)
	}
	t.Fatal("UDP bind conflict after three fixture attempts")
	return nil, nil, nil
}

func hostFixtureWithOpenHook(t *testing.T, protocol string, beforeOpen func(int, string) func()) []*managedsql.Host {
	t.Helper()
	for attempt := 0; attempt < 3; attempt++ {
		hosts, _, _, err := hostFixtureAttempt(t, protocol, beforeOpen)
		if err == nil {
			return hosts
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
		t.Logf("retrying fixture after UDP bind conflict: %v", err)
	}
	t.Fatal("UDP bind conflict after three fixture attempts")
	return nil
}

func hostFixtureAttempt(t *testing.T, protocol string, beforeOpen func(int, string) func()) ([]*managedsql.Host, []managedsql.Config, *s3FaultController, error) {
	t.Helper()
	ctx := context.Background()
	s3, fault := hostFixtureStoreWithFault(t)
	var mu sync.Mutex
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(`{"apiVersion":"rhiza.mrchypark.dev/v1alpha2","kind":"RhizaCluster","metadata":{"name":"cluster","namespace":"ns","uid":"uid","resourceVersion":"1"},"spec":{"logicalID":"logical","genesisIntent":"Create","replicas":3,"workload":{"podTemplate":{"spec":{"containers":[{"name":"app","image":"image"}]}}}},"status":{}}`), &obj); err != nil {
		t.Fatal(err)
	}
	var spec map[string]json.RawMessage
	_ = json.Unmarshal(obj["spec"], &spec)
	spec["applicationProtocol"], _ = json.Marshal(protocol)
	obj["spec"], _ = json.Marshal(spec)
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/deployments/") {
			name, _ := operator.V1Alpha2GenesisDeploymentName("uid")
			_, _ = fmt.Fprintf(w, `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":%q,"namespace":"ns","uid":"deployment","resourceVersion":"1","labels":{"rhiza.mrchypark.dev/cluster-uid":"uid","rhiza.mrchypark.dev/generation":"0"},"ownerReferences":[{"apiVersion":"rhiza.mrchypark.dev/v1alpha2","kind":"RhizaCluster","name":"cluster","uid":"uid","controller":true}]}}`, name)
			return
		}
		if r.Method == http.MethodPut {
			var next map[string]json.RawMessage
			if json.NewDecoder(r.Body).Decode(&next) != nil {
				w.WriteHeader(400)
				return
			}
			var old, new map[string]any
			_ = json.Unmarshal(obj["metadata"], &old)
			_ = json.Unmarshal(next["metadata"], &new)
			if old["resourceVersion"] != new["resourceVersion"] {
				w.WriteHeader(409)
				return
			}
			rv, _ := strconv.Atoi(old["resourceVersion"].(string))
			new["resourceVersion"] = strconv.Itoa(rv + 1)
			next["metadata"], _ = json.Marshal(new)
			obj = next
		}
		_ = json.NewEncoder(w).Encode(obj)
	}))
	t.Cleanup(kube.Close)
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	store := &operator.V1Alpha2StatusStore{Kube: &operator.Kubernetes{BaseURL: kube.URL, Namespace: "ns", TokenFile: token, Client: kube.Client()}}
	ref := operator.V1Alpha2ClusterRef{Name: "cluster", Namespace: "ns", UID: "uid"}
	clusterHash := sha256.Sum256([]byte("rhiza-managed-cluster-v1\x00uid\x000"))
	var identity managedsql.RuntimeConfig
	setHostFixtureString(&identity.ClusterID, fmt.Sprintf("rhiza-c-%x", clusterHash))
	clusterID := identity.ClusterID
	namespace, err := node.ManagedNamespaceFor("", "uid", 0, "assignment", string(clusterID))
	if err != nil {
		t.Fatal(err)
	}
	configs := make([]managedsql.Config, 3)
	members := make([]quepaxa.Member, 3)
	sockets := make([]net.PacketConn, len(configs))
	defer func() {
		for _, conn := range sockets {
			if conn != nil {
				if err := conn.Close(); err != nil {
					t.Error(err)
				}
			}
		}
	}()
	for i := range configs {
		pod := fmt.Sprintf("pod-%d", i)
		h := sha256.Sum256([]byte("rhiza-managed-node-v1\x00" + pod))
		id := quepaxa.NodeID(fmt.Sprintf("rhiza-n-%x", h))
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		sockets[i] = conn
		addr := conn.LocalAddr().String()
		peerToken := fmt.Sprintf("peer-%d", i)
		members[i] = quepaxa.Member{ID: id, PeerURL: "quic://" + addr, PublicKey: quepaxa.PublicKey(network.PeerPublicKey(clusterID, id, peerToken))}
		configs[i].Runtime = managedsql.RuntimeConfig{NodeID: id, ClusterID: clusterID, ObjStorePrefix: namespace.ConfigPrefix, DataDir: t.TempDir(), PeerAddr: addr, PeerToken: peerToken, AdminToken: "fixture-admin", ObjStoreProvider: "s3", ObjStoreEndpoint: strings.TrimPrefix(s3.URL, "http://"), ObjStoreInsecure: true, ObjStoreBucket: "bucket", ObjStoreRegion: "us-east-1", ObjStoreAccessKey: "fixture", ObjStoreSecretKey: "fixture", ObjStoreDurability: "before-ack"}
	}
	for i := range configs {
		configs[i].Runtime.Members = members
	}
	n := node.New(&configs[0].Runtime)
	source, _, err := n.PreparedStartupBindingDigestsForProtocol(protocol)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := n.ManagedBootstrapPlanDigestForProtocol(source, protocol, protocol)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := operator.NewV1Alpha2ApplicationInitPlan(ref, "logical", "deployment", "assignment", source, digest, protocol)
	if err != nil {
		t.Fatal(err)
	}
	plan.ApplicationProtocol = protocol
	name, _ := operator.V1Alpha2GenesisDeploymentName(ref.UID)
	bootstrap := operator.V1Alpha2BootstrapPlan{ClusterID: clusterID, PhysicalBinding: source, EvidenceFormat: protocol, Durability: "before-ack"}
	for i, member := range members {
		bootstrap.Members = append(bootstrap.Members, operator.V1Alpha2BootstrapMember{PodUID: fmt.Sprintf("pod-%d", i), Member: member})
	}
	if _, err = operator.InitializeV1Alpha2AuthorityWithBootstrap(ctx, store, ref, name, plan, bootstrap); err != nil {
		t.Fatal(err)
	}
	hosts := make([]*managedsql.Host, 3)
	for i := range hosts {
		configs[i].Store = store
		configs[i].Ref = ref
		configs[i].Plan = plan
		configs[i].PodUID = fmt.Sprintf("pod-%d", i)
		if err := sockets[i].Close(); err != nil {
			t.Fatal(err)
		}
		sockets[i] = nil
		release := func() {}
		if beforeOpen != nil {
			release = beforeOpen(i, configs[i].Runtime.PeerAddr)
		}
		host, err := managedsql.Open(ctx, configs[i])
		release()
		if host != nil {
			hosts[i] = host
			t.Cleanup(func() {
				if err := host.Close(); err != nil {
					t.Error(err)
				}
			})
		}
		if err != nil {
			for _, opened := range hosts {
				if opened != nil {
					if closeErr := opened.Close(); closeErr != nil {
						t.Fatalf("close failed fixture: %v (open: %v)", closeErr, err)
					}
				}
			}
			kube.Close()
			s3.Close()
			return nil, nil, nil, err
		}
	}
	return hosts, configs, fault, nil
}

func TestHostFixturePortConflict(t *testing.T) {
	secondNodeOpens := 0
	_ = hostFixtureWithOpenHook(t, "rhiza-managed-request-append-only/v1", func(i int, addr string) func() {
		if i != 1 {
			return func() {}
		}
		secondNodeOpens++
		if secondNodeOpens != 1 {
			return func() {}
		}
		conn, err := net.ListenPacket("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := conn.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	if secondNodeOpens != 2 {
		t.Fatalf("expected one retry after UDP bind conflict, got %d attempts", secondNodeOpens)
	}
}

func TestHostIntegration(t *testing.T) {
	for _, protocol := range []string{"rhiza-managed-request-append-only/v1", "rhiza-managed-request-graph-append-only/v1"} {
		t.Run(protocol, func(t *testing.T) {
			hosts := hostFixture(t, protocol)
			db, err := NewDatabase(hosts[0])
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			for _, host := range hosts {
				for {
					if err := host.Ready(ctx); err == nil {
						break
					}
					select {
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					case <-time.After(20 * time.Millisecond):
					}
				}
			}
			_, err = db.Execute(ctx, rhiza.ExecuteRequest{RequestID: "schema", SQL: "CREATE TABLE fixture (id INTEGER PRIMARY KEY, value TEXT)"})
			if err != nil {
				t.Fatal(err)
			}
			one := int64(1)
			insertReq := rhiza.ExecuteRequest{RequestID: "insert", Statements: []rhiza.SQLStatement{{SQL: "INSERT INTO fixture VALUES (1, 'one') RETURNING value", WantRows: true, ExpectedReturnedRows: &one}}}
			result, err := db.Execute(ctx, insertReq)
			if err != nil || result.Status != rhiza.MutationCommitted || len(result.Statements) != 1 || !reflect.DeepEqual(result.Statements[0].Rows, [][]any{{"one"}}) {
				t.Fatalf("SQL result=%+v err=%v", result, err)
			}
			sqlStatus, err := db.RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: rhiza.RequestKindSQL, RequestID: insertReq.RequestID})
			if err != nil || sqlStatus.State != rhiza.RequestStateCommitted || sqlStatus.Receipt == nil || *sqlStatus.Receipt != result.MutationReceipt {
				t.Fatalf("SQL RequestStatus=%+v err=%v", sqlStatus, err)
			}
			resolvedInsert, err := db.ResolveExecute(ctx, insertReq)
			if err != nil || resolvedInsert.State != rhiza.ResolveExecuteRetained || resolvedInsert.Durability != rhiza.ResolveExecuteDurabilityConfirmed || resolvedInsert.Receipt == nil || *resolvedInsert.Receipt != result.MutationReceipt || !reflect.DeepEqual(resolvedInsert.Statements, result.Statements) {
				t.Fatalf("SQL ResolveExecute=%+v err=%v", resolvedInsert, err)
			}
			conflictReq := rhiza.ExecuteRequest{RequestID: insertReq.RequestID, SQL: "INSERT INTO fixture VALUES (99, 'conflict')"}
			if _, err := db.ResolveExecute(ctx, conflictReq); !errors.Is(err, rhiza.ErrRequestConflict) {
				t.Fatalf("conflicting ResolveExecute err=%v, want ErrRequestConflict", err)
			}
			missingStatus, err := db.RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: rhiza.RequestKindSQL, RequestID: "missing"})
			if err != nil || missingStatus.State != rhiza.RequestStateUnknownOrExpired || missingStatus.Receipt != nil {
				t.Fatalf("missing RequestStatus=%+v err=%v", missingStatus, err)
			}
			missingResolved, err := db.ResolveExecute(ctx, rhiza.ExecuteRequest{RequestID: "missing", SQL: "SELECT 1"})
			if err != nil || missingResolved.State != rhiza.ResolveExecuteUnknownOrExpired || missingResolved.Durability != rhiza.ResolveExecuteDurabilityUnknown || missingResolved.Receipt != nil {
				t.Fatalf("missing ResolveExecute=%+v err=%v", missingResolved, err)
			}
			rejectReq := rhiza.ExecuteRequest{RequestID: "reject-sql", Statements: []rhiza.SQLStatement{{SQL: "UPDATE fixture SET value='nope' WHERE id=999", ExpectedRowsAffected: &one}}}
			rejectedResp, err := db.Execute(ctx, rejectReq)
			if err != nil || rejectedResp.Status != rhiza.MutationRejected || rejectedResp.ErrorCode != rhiza.MutationErrorCodePreconditionFailed {
				t.Fatalf("rejected SQL=%+v err=%v", rejectedResp, err)
			}
			rejectedStatus, err := db.RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: rhiza.RequestKindSQL, RequestID: rejectReq.RequestID})
			if err != nil || rejectedStatus.State != rhiza.RequestStateRejected || rejectedStatus.Receipt == nil || *rejectedStatus.Receipt != rejectedResp.MutationReceipt {
				t.Fatalf("rejected RequestStatus=%+v err=%v", rejectedStatus, err)
			}
			rejectedResolved, err := db.ResolveExecute(ctx, rejectReq)
			if err != nil || rejectedResolved.State != rhiza.ResolveExecuteRetained || rejectedResolved.Durability != rhiza.ResolveExecuteDurabilityConfirmed || rejectedResolved.Receipt == nil || *rejectedResolved.Receipt != rejectedResp.MutationReceipt {
				t.Fatalf("rejected ResolveExecute=%+v err=%v", rejectedResolved, err)
			}
			recoveredViaStorage, err := storage.Execute(ctx, unknownSubmitExecutor{db: db}, insertReq)
			if err != nil || recoveredViaStorage.MutationReceipt != result.MutationReceipt || !reflect.DeepEqual(recoveredViaStorage.Statements, result.Statements) {
				t.Fatalf("storage.Execute committed recovery=%+v err=%v", recoveredViaStorage, err)
			}
			if _, err := storage.Execute(ctx, unknownSubmitExecutor{db: db}, rejectReq); err == nil || errors.Is(err, rhiza.ErrCommitUnknown) || !strings.Contains(err.Error(), "status=rejected") {
				t.Fatalf("storage.Execute rejected recovery err=%v", err)
			}
			zero := int64(0)
			conditional, err := db.Execute(ctx, rhiza.ExecuteRequest{RequestID: "conditional", Statements: []rhiza.SQLStatement{{SQL: "UPDATE fixture SET value='changed' WHERE id=2 RETURNING value", WantRows: true, ExpectedReturnedRows: &zero}}})
			if err != nil || conditional.Status != rhiza.MutationCommitted || len(conditional.Statements) != 1 || len(conditional.Statements[0].Rows) != 0 {
				t.Fatalf("conditional SQL=%+v err=%v", conditional, err)
			}
			rows, err := db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT value FROM fixture WHERE id=1", Consistency: rhiza.ConsistencyLinearizable})
			if err != nil || !reflect.DeepEqual(rows.Rows, [][]any{{"one"}}) {
				t.Fatalf("SQL query=%+v err=%v", rows, err)
			}
			cas, err := db.KVCAS(ctx, rhiza.KVMutationRequest{RequestID: "cas", Key: "key", Value: []byte("value")})
			if err != nil || !cas.Applied || cas.Status != rhiza.MutationCommitted {
				t.Fatalf("CAS=%+v err=%v", cas, err)
			}
			kvStatus, err := db.RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: rhiza.RequestKindKV, RequestID: "cas"})
			if err != nil || kvStatus.State != rhiza.RequestStateCommitted || kvStatus.Receipt == nil || *kvStatus.Receipt != cas.MutationReceipt {
				t.Fatalf("KV RequestStatus=%+v err=%v", kvStatus, err)
			}
			failed, err := db.KVCAS(ctx, rhiza.KVMutationRequest{RequestID: "cas-mismatch", Key: "key", ExpectedExists: true, Expected: []byte("wrong"), Value: []byte("changed")})
			if err != nil || failed.Status != rhiza.MutationCommitted || failed.Applied {
				t.Fatalf("failed CAS=%+v err=%v", failed, err)
			}
			got, err := db.KVGet(ctx, rhiza.KVGetRequest{Key: "key"})
			if err != nil || !got.Found || string(got.Value) != "value" {
				t.Fatalf("KV=%+v err=%v", got, err)
			}
			for _, selector := range []network.RequestStatusRequest{{Kind: "sql", RequestID: "insert"}, {Kind: "kv", RequestID: "cas"}} {
				recovered, err := hosts[0].RecoverRequest(ctx, selector)
				if err != nil || recovered.Kind != selector.Kind || string(recovered.RequestID) != selector.RequestID || selector.Kind == "sql" && (recovered.SQL == nil || !reflect.DeepEqual(*recovered.SQL, result)) || selector.Kind == "kv" && (recovered.KV == nil || *recovered.KV != cas) {
					t.Fatalf("recover %s=%+v err=%v", selector.Kind, recovered, err)
				}
			}
			if _, err := hosts[0].RecoverRequest(ctx, network.RequestStatusRequest{Kind: "sql", RequestID: "missing"}); !errors.Is(err, rhiza.ErrCommitUnknown) {
				t.Fatalf("missing request must remain unknown: %v", err)
			}
			if _, err := hosts[0].RecoverPendingDetailed(ctx); !errors.Is(err, rhiza.ErrCommitUnknown) {
				t.Fatalf("no exact pending target must remain unknown: %v", err)
			}

			databases := []*Database{db, nil}
			databases[1], err = NewDatabase(hosts[1])
			if err != nil {
				t.Fatal(err)
			}
			type casResult struct {
				response rhiza.KVMutationResponse
				err      error
				voter    int
			}
			start := make(chan struct{})
			results := make(chan casResult, 2)
			for i, voter := range databases {
				go func(i int, voter *Database) {
					<-start
					response, err := voter.KVCAS(ctx, rhiza.KVMutationRequest{RequestID: fmt.Sprintf("concurrent-%d", i), Key: "race", Value: []byte(fmt.Sprintf("voter-%d", i))})
					results <- casResult{response, err, i}
				}(i, voter)
			}
			close(start)
			applied := 0
			winner := ""
			casFailed := false
			for range databases {
				result := <-results
				if result.err != nil || result.response.Status != rhiza.MutationCommitted {
					t.Errorf("voter %d concurrent CAS=%+v not_submitted=%t unknown=%t not_ready=%t deadline=%t error_chain=%s", result.voter, result.response, errors.Is(result.err, managedsql.ErrKVNotSubmitted), errors.Is(result.err, rhiza.ErrCommitUnknown), errors.Is(result.err, rhiza.ErrNotReady), errors.Is(result.err, context.DeadlineExceeded), hostErrorChain(result.err))
					casFailed = true
					continue
				}
				if result.response.Applied {
					applied++
					winner = fmt.Sprintf("voter-%d", result.voter)
				}
			}
			if casFailed {
				return
			}
			if applied != 1 {
				t.Fatalf("concurrent CAS applied %d times, want 1", applied)
			}
			if err := hosts[2].Close(); err != nil {
				t.Fatal(err)
			}
			for i, voter := range databases {
				got, err := voter.KVGet(ctx, rhiza.KVGetRequest{Key: "race", Consistency: rhiza.ConsistencyLinearizable})
				if err != nil || !got.Found || string(got.Value) != winner {
					t.Fatalf("voter %d KV=%+v err=%v", i, got, err)
				}
				rows, err := voter.Query(ctx, rhiza.QueryRequest{SQL: "SELECT value FROM fixture WHERE id=1", Consistency: rhiza.ConsistencyLinearizable})
				if err != nil || !reflect.DeepEqual(rows.Rows, [][]any{{"one"}}) {
					t.Fatalf("voter %d SQL=%+v err=%v", i, rows, err)
				}
			}
		})
	}
}

type unknownSubmitExecutor struct {
	db *Database
}

func (u unknownSubmitExecutor) Execute(context.Context, rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	return rhiza.ExecuteResponse{}, rhiza.ErrCommitUnknown
}

func (u unknownSubmitExecutor) ResolveExecute(ctx context.Context, req rhiza.ExecuteRequest) (rhiza.ResolveExecuteResult, error) {
	return u.db.ResolveExecute(ctx, req)
}

func TestHostResolveExecuteBeforeAckDurabilityFaultAndReopen(t *testing.T) {
	hosts, configs, fault := hostFixtureWithConfig(t, "rhiza-managed-request-append-only/v1")
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	for _, host := range hosts {
		for host.Ready(ctx) != nil {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	db0, err := NewDatabase(hosts[0])
	if err != nil {
		t.Fatal(err)
	}
	db1, err := NewDatabase(hosts[1])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db0.Execute(ctx, rhiza.ExecuteRequest{RequestID: "schema", SQL: "CREATE TABLE recovery_items (id INTEGER PRIMARY KEY, val TEXT)"}); err != nil {
		t.Fatal(err)
	}
	one := int64(1)
	rejectReq := rhiza.ExecuteRequest{
		RequestID: "pre-fault-reject",
		Statements: []rhiza.SQLStatement{
			{SQL: "UPDATE recovery_items SET val='missing' WHERE id=999", ExpectedRowsAffected: &one},
		},
	}
	rejectResp, err := db0.Execute(ctx, rejectReq)
	if err != nil || rejectResp.Status != rhiza.MutationRejected {
		t.Fatalf("rejectReq=%+v err=%v", rejectResp, err)
	}

	entered, release := fault.arm("archive/head.bin")
	xctx, cancelX := context.WithCancel(ctx)
	var wg sync.WaitGroup
	t.Cleanup(func() {
		release()
		cancelX()
		wg.Wait()
	})

	insertReq := rhiza.ExecuteRequest{
		RequestID: "before-ack-insert",
		Statements: []rhiza.SQLStatement{
			{SQL: "INSERT INTO recovery_items VALUES (1, 'durable') RETURNING val", WantRows: true, ExpectedReturnedRows: &one},
		},
	}
	type execOutcome struct {
		resp rhiza.ExecuteResponse
		err  error
	}
	done := make(chan execOutcome, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		resp, err := db0.Execute(xctx, insertReq)
		done <- execOutcome{resp: resp, err: err}
	}()

	select {
	case <-entered:
	case out := <-done:
		t.Fatalf("Execute finished before archive/head.bin gate: %+v err=%v", out.resp, out.err)
	case <-ctx.Done():
		t.Fatal("archive/head.bin gate not reached:", ctx.Err())
	}

	var appliedReceipt rhiza.MutationReceipt
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for appliedReceipt.Slot == 0 {
		status, statusErr := db0.RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: rhiza.RequestKindSQL, RequestID: insertReq.RequestID})
		if statusErr == nil && status.State == rhiza.RequestStateCommitted && status.Receipt != nil && status.Receipt.Slot != 0 {
			appliedReceipt = *status.Receipt
			break
		}
		select {
		case out := <-done:
			t.Fatalf("Execute finished before local apply: %+v err=%v", out.resp, out.err)
		case <-ctx.Done():
			t.Fatalf("applied receipt not observed while PUT blocked: %v (last statusErr=%v)", ctx.Err(), statusErr)
		case <-tick.C:
		}
	}

	cancelX()
	var out execOutcome
	select {
	case out = <-done:
	case <-ctx.Done():
		t.Fatal("canceled Execute did not return:", ctx.Err())
	}
	if !errors.Is(out.err, rhiza.ErrCommitUnknown) || !errors.Is(out.err, context.Canceled) {
		t.Fatalf("canceled before-ack Execute got resp=%+v err=%v, want ErrCommitUnknown+Canceled", out.resp, out.err)
	}

	// While archive/head.bin PUT is still blocked, ResolveExecute must fail closed
	// and never claim ResolveExecuteDurabilityConfirmed.
	shortCtx, cancelShort := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancelShort()
	blockedRes, blockedErr := db0.ResolveExecute(shortCtx, insertReq)
	if blockedErr == nil || !errors.Is(blockedErr, rhiza.ErrCommitUnknown) || blockedRes.State != rhiza.ResolveExecuteUnknownOrExpired || blockedRes.Durability != rhiza.ResolveExecuteDurabilityUnknown || blockedRes.Receipt != nil {
		t.Fatalf("blocked ResolveExecute=%+v err=%v", blockedRes, blockedErr)
	}
	if !errors.Is(blockedErr, context.DeadlineExceeded) && !errors.Is(blockedErr, rhiza.ErrDurabilityUnavailable) {
		t.Fatalf("blocked ResolveExecute err=%v, want DeadlineExceeded or ErrDurabilityUnavailable", blockedErr)
	}

	// Unblock S3 PUTs and verify leader + follower recovery.
	release()

	resolved0, err := db0.ResolveExecute(ctx, insertReq)
	if err != nil || resolved0.State != rhiza.ResolveExecuteRetained || resolved0.Durability != rhiza.ResolveExecuteDurabilityConfirmed || resolved0.Receipt == nil || *resolved0.Receipt != appliedReceipt || len(resolved0.Statements) != 1 || !reflect.DeepEqual(resolved0.Statements[0].Rows, [][]any{{"durable"}}) {
		t.Fatalf("leader ResolveExecute=%+v err=%v", resolved0, err)
	}
	conflictReq := rhiza.ExecuteRequest{RequestID: insertReq.RequestID, SQL: "INSERT INTO recovery_items VALUES (2, 'conflict')"}
	if _, err := db0.ResolveExecute(ctx, conflictReq); !errors.Is(err, rhiza.ErrRequestConflict) {
		t.Fatalf("conflict ResolveExecute err=%v, want ErrRequestConflict", err)
	}

	resolved1, err := db1.ResolveExecute(ctx, insertReq)
	if err != nil || resolved1.State != rhiza.ResolveExecuteRetained || resolved1.Durability != rhiza.ResolveExecuteDurabilityConfirmed || resolved1.Receipt == nil || *resolved1.Receipt != appliedReceipt || len(resolved1.Statements) != 1 || !reflect.DeepEqual(resolved1.Statements[0].Rows, [][]any{{"durable"}}) {
		t.Fatalf("follower ResolveExecute=%+v err=%v", resolved1, err)
	}

	countRows, err := db0.Query(ctx, rhiza.QueryRequest{SQL: "SELECT COUNT(*) FROM recovery_items", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || !reflect.DeepEqual(countRows.Rows, [][]any{{int64(1)}}) {
		t.Fatalf("row count=%+v err=%v", countRows, err)
	}

	storageRecovered, err := storage.Execute(ctx, unknownSubmitExecutor{db: db0}, insertReq)
	if err != nil || storageRecovered.MutationReceipt != appliedReceipt || len(storageRecovered.Statements) != 1 || !reflect.DeepEqual(storageRecovered.Statements[0].Rows, [][]any{{"durable"}}) {
		t.Fatalf("storage.Execute committed recovery=%+v err=%v", storageRecovered, err)
	}
	if _, err := storage.Execute(ctx, unknownSubmitExecutor{db: db0}, rejectReq); err == nil || errors.Is(err, rhiza.ErrCommitUnknown) || !strings.Contains(err.Error(), "status=rejected") {
		t.Fatalf("storage.Execute rejected recovery err=%v", err)
	}

	// Reopen hosts[0] and verify retained original recovery and close boundary.
	if err := hosts[0].Close(); err != nil {
		t.Fatal(err)
	}
	reopenedHost, err := managedsql.Open(ctx, configs[0])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if reopenedHost != nil {
			_ = reopenedHost.Close()
		}
	})
	for reopenedHost.Ready(ctx) != nil {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	reopenedDB, err := NewDatabase(reopenedHost)
	if err != nil {
		t.Fatal(err)
	}
	reopenedStatus, err := reopenedDB.RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: rhiza.RequestKindSQL, RequestID: insertReq.RequestID})
	if err != nil || reopenedStatus.State != rhiza.RequestStateCommitted || reopenedStatus.Receipt == nil || *reopenedStatus.Receipt != appliedReceipt {
		t.Fatalf("reopened RequestStatus=%+v err=%v", reopenedStatus, err)
	}
	reopenedResolved, err := reopenedDB.ResolveExecute(ctx, insertReq)
	if err != nil || reopenedResolved.State != rhiza.ResolveExecuteRetained || reopenedResolved.Durability != rhiza.ResolveExecuteDurabilityConfirmed || reopenedResolved.Receipt == nil || *reopenedResolved.Receipt != appliedReceipt {
		t.Fatalf("reopened ResolveExecute=%+v err=%v", reopenedResolved, err)
	}
	missingResolved, err := reopenedDB.ResolveExecute(ctx, rhiza.ExecuteRequest{RequestID: "missing-after-reopen", SQL: "SELECT 1"})
	if err != nil || missingResolved.State != rhiza.ResolveExecuteUnknownOrExpired || missingResolved.Durability != rhiza.ResolveExecuteDurabilityUnknown || missingResolved.Receipt != nil {
		t.Fatalf("missing-after-reopen ResolveExecute=%+v err=%v", missingResolved, err)
	}

	if err := reopenedHost.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := reopenedDB.RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: rhiza.RequestKindSQL, RequestID: insertReq.RequestID}); err == nil {
		t.Fatal("closed reopened host accepted RequestStatus")
	}
	if _, err := reopenedDB.ResolveExecute(ctx, insertReq); err == nil {
		t.Fatal("closed reopened host accepted ResolveExecute")
	}

	// Verify real Host.RecoverRequest admission failure (Kube API HTTP 500)
	// fails closed on an already-committed request instead of returning nil error.
	var failKube atomic.Bool
	origKube := configs[0].Store.Kube
	origTransport := origKube.Client.Transport
	if origTransport == nil {
		origTransport = http.DefaultTransport
	}
	kubeCopy := *origKube
	clientCopy := *origKube.Client
	clientCopy.Transport = kubeFaultRoundTripper{base: origTransport, fail: &failKube}
	kubeCopy.Client = &clientCopy
	failCfg := configs[0]
	failCfg.Store = &operator.V1Alpha2StatusStore{Kube: &kubeCopy}
	admissionFailHost, err := managedsql.Open(ctx, failCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := admissionFailHost.Close(); err != nil {
			t.Error(err)
		}
	})
	failKube.Store(true)
	admissionFailDB, err := NewDatabase(admissionFailHost)
	if err != nil {
		t.Fatal(err)
	}
	failRes, failErr := admissionFailDB.ResolveExecute(ctx, insertReq)
	if failErr == nil || !errors.Is(failErr, rhiza.ErrCommitUnknown) || failRes.State != rhiza.ResolveExecuteUnknownOrExpired || failRes.Durability != rhiza.ResolveExecuteDurabilityUnknown || failRes.Receipt != nil {
		t.Fatalf("admission outage ResolveExecute=%+v err=%v, want fail-closed ErrCommitUnknown", failRes, failErr)
	}
	if mc, ok := managedsql.MutationErrorContext(failErr); !ok || mc.Slot != 0 {
		t.Fatalf("expected Slot==0 MutationErrorContext on admission outage, got ok=%t mc=%+v err=%v", ok, mc, failErr)
	}
}

type kubeFaultRoundTripper struct {
	base http.RoundTripper
	fail *atomic.Bool
}

func (rt kubeFaultRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	if rt.fail.Load() {
		return &http.Response{
			StatusCode: http.StatusInternalServerError,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"message":"simulated kube API outage"}`)),
			Request:    r,
		}, nil
	}
	return rt.base.RoundTrip(r)
}

type postCommitUnknownV49V52DB struct {
	*Database
	v49Intercepted *bool
	v52Intercepted *bool
}

func (w postCommitUnknownV49V52DB) Execute(ctx context.Context, req rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	resp, err := w.Database.Execute(ctx, req)
	if err == nil && req.RequestID == "goauthy-schema-v49" {
		*w.v49Intercepted = true
		return rhiza.ExecuteResponse{}, rhiza.ErrCommitUnknown
	}
	if err == nil && req.RequestID == "goauthy-schema-v52" {
		*w.v52Intercepted = true
		return rhiza.ExecuteResponse{}, rhiza.ErrCommitUnknown
	}
	return resp, err
}

func TestHostStorageMigrateAndRequestStatus(t *testing.T) {
	hosts := hostFixture(t, "rhiza-managed-request-append-only/v1")
	ctx, cancel := context.WithTimeout(t.Context(), 240*time.Second)
	defer cancel()
	for _, host := range hosts {
		for host.Ready(ctx) != nil {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	db, err := NewDatabase(hosts[0])
	if err != nil {
		t.Fatal(err)
	}
	var v49Intercepted, v52Intercepted bool
	wrapped := postCommitUnknownV49V52DB{
		Database:       db,
		v49Intercepted: &v49Intercepted,
		v52Intercepted: &v52Intercepted,
	}
	if err := storage.Migrate(ctx, wrapped); err != nil {
		t.Fatalf("storage.Migrate: %v", err)
	}
	if !v49Intercepted || !v52Intercepted {
		t.Fatalf("expected v49/v52 ErrCommitUnknown interception, got v49=%t v52=%t", v49Intercepted, v52Intercepted)
	}
	for _, id := range []string{"goauthy-schema-v49", "goauthy-schema-v52"} {
		status, err := db.RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: rhiza.RequestKindSQL, RequestID: id})
		if err != nil || status.State != rhiza.RequestStateCommitted || status.Receipt == nil || status.Receipt.Status != rhiza.MutationCommitted {
			t.Fatalf("migration RequestStatus(%q)=%+v err=%v", id, status, err)
		}
	}
}

func setHostFixtureString[T ~string](target *T, value string) { *target = T(value) }

func hostErrorChain(err error) string {
	if err == nil {
		return "<nil>"
	}
	parts := []string{fmt.Sprintf("%T: %v", err, err)}
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		for _, cause := range multi.Unwrap() {
			parts = append(parts, hostErrorChain(cause))
		}
	} else if cause := errors.Unwrap(err); cause != nil {
		parts = append(parts, hostErrorChain(cause))
	}
	return strings.Join(parts, " -> ")
}

type replacementPodRecord struct {
	Name        string
	UID         string
	IP          string
	PrepareDone bool
	PrepareMsg  string
	MainRunning bool
}

type replacementKubeMock struct {
	mu         sync.Mutex
	clusterObj map[string]json.RawMessage
	deployment map[string]any
	replicaSet map[string]any
	pods       map[string]replacementPodRecord
	podListRV  int
	depName    string
	rsName     string
	namespace  string
	ref        operator.V1Alpha2ClusterRef
}

func newReplacementKubeMock(t *testing.T, protocol string, voterCount int) (*replacementKubeMock, *operator.V1Alpha2StatusStore, operator.V1Alpha2ClusterRef) {
	t.Helper()
	ref := operator.V1Alpha2ClusterRef{Name: "cluster", Namespace: "ns", UID: "uid"}
	depName, err := operator.V1Alpha2GenesisDeploymentName(ref.UID)
	if err != nil {
		t.Fatal(err)
	}
	rsName := depName + "-rs"
	m := &replacementKubeMock{
		pods:      make(map[string]replacementPodRecord),
		podListRV: 1,
		depName:   depName,
		rsName:    rsName,
		namespace: ref.Namespace,
		ref:       ref,
	}
	m.deployment = map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":            depName,
			"namespace":       ref.Namespace,
			"uid":             "deployment",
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
	m.replicaSet = map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "ReplicaSet",
		"metadata": map[string]any{
			"name":            rsName,
			"namespace":       ref.Namespace,
			"uid":             "rs-uid",
			"resourceVersion": "1",
			"ownerReferences": []any{map[string]any{
				"apiVersion": "apps/v1",
				"kind":       "Deployment",
				"name":       depName,
				"uid":        "deployment",
				"controller": true,
			}},
		},
	}
	doc := map[string]any{
		"apiVersion": operator.V1Alpha2APIVersion,
		"kind":       "RhizaCluster",
		"metadata": map[string]any{
			"name":            ref.Name,
			"namespace":       ref.Namespace,
			"uid":             ref.UID,
			"resourceVersion": "1",
		},
		"spec": map[string]any{
			"logicalID":           "logical",
			"genesisIntent":       "Create",
			"replicas":            voterCount,
			"applicationProtocol": protocol,
			"workload": map[string]any{
				"podTemplate": map[string]any{
					"spec": map[string]any{
						"containers": []any{map[string]any{"name": "app", "image": "image"}},
					},
				},
			},
		},
		"status": map[string]any{},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &m.clusterObj); err != nil {
		t.Fatal(err)
	}

	kube := httptest.NewTLSServer(http.HandlerFunc(m.serveHTTP))
	t.Cleanup(kube.Close)
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	store := &operator.V1Alpha2StatusStore{
		Kube: &operator.Kubernetes{BaseURL: kube.URL, Namespace: ref.Namespace, TokenFile: token, Client: kube.Client()},
	}
	return m, store, ref
}

func (m *replacementKubeMock) setPod(p replacementPodRecord) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p.IP == "" {
		p.IP = "127.0.0.1"
	}
	m.pods[p.Name] = p
	m.podListRV++
}

func (m *replacementKubeMock) deletePod(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.pods, name)
	m.podListRV++
}

func (m *replacementKubeMock) setVoterCount(count int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var spec map[string]json.RawMessage
	_ = json.Unmarshal(m.clusterObj["spec"], &spec)
	spec["replicas"], _ = json.Marshal(count)
	m.clusterObj["spec"], _ = json.Marshal(spec)

	var meta map[string]any
	_ = json.Unmarshal(m.clusterObj["metadata"], &meta)
	rv, _ := strconv.Atoi(fmt.Sprint(meta["resourceVersion"]))
	meta["resourceVersion"] = strconv.Itoa(rv + 1)
	m.clusterObj["metadata"], _ = json.Marshal(meta)
}

func (m *replacementKubeMock) podJSON(p replacementPodRecord) map[string]any {
	var initStatuses []any
	if p.PrepareDone {
		initStatuses = append(initStatuses, map[string]any{
			"name": operator.V1Alpha2PrepareIdentityContainer,
			"state": map[string]any{
				"terminated": map[string]any{
					"exitCode": 0,
					"message":  p.PrepareMsg,
				},
			},
		})
	}
	var containerStatuses []any
	if p.MainRunning {
		containerStatuses = append(containerStatuses, map[string]any{
			"name":         "goauthy",
			"restartCount": 0,
			"state":        map[string]any{"running": map[string]any{}},
		})
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":            p.Name,
			"namespace":       m.namespace,
			"uid":             p.UID,
			"resourceVersion": "1",
			"labels": map[string]string{
				"rhiza.mrchypark.dev/cluster-uid": m.ref.UID,
				"rhiza.mrchypark.dev/generation":  "0",
			},
			"ownerReferences": []any{map[string]any{
				"apiVersion": "apps/v1",
				"kind":       "ReplicaSet",
				"name":       m.rsName,
				"uid":        "rs-uid",
				"controller": true,
			}},
		},
		"status": map[string]any{
			"phase":                 "Running",
			"podIP":                 p.IP,
			"initContainerStatuses": initStatuses,
			"containerStatuses":     containerStatuses,
		},
	}
}

func (m *replacementKubeMock) serveHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	p := r.URL.Path
	if strings.HasSuffix(p, "/deployments/"+m.depName) {
		_ = json.NewEncoder(w).Encode(m.deployment)
		return
	}
	if strings.HasSuffix(p, "/replicasets/"+m.rsName) {
		_ = json.NewEncoder(w).Encode(m.replicaSet)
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
			"metadata":   map[string]any{"resourceVersion": strconv.Itoa(m.podListRV)},
			"items":      items,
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
	if r.Method == http.MethodPut {
		var next map[string]json.RawMessage
		if json.NewDecoder(r.Body).Decode(&next) != nil {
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
		rv, _ := strconv.Atoi(fmt.Sprint(oldMeta["resourceVersion"]))
		newMeta["resourceVersion"] = strconv.Itoa(rv + 1)
		next["metadata"], _ = json.Marshal(newMeta)
		m.clusterObj = next
	}
	_ = json.NewEncoder(w).Encode(m.clusterObj)
}

type replacementFixture struct {
	kube     *replacementKubeMock
	store    *operator.V1Alpha2StatusStore
	ref      operator.V1Alpha2ClusterRef
	s3       *httptest.Server
	configs  []managedsql.Config
	hosts    []*managedsql.Host
	runtimes []*Runtime
}

type candidatePodFixture struct {
	PodName      string
	PodUID       string
	NodeID       quepaxa.NodeID
	PeerAddr     string
	PeerPort     int
	PeerToken    string
	PublicKey    quepaxa.PublicKey
	IdentityPath string
	BootstrapOut string
	RepairOut    string
	DataDir      string
	Profile      operator.V1Alpha2RuntimeProfile
}

func newReplacementFixture(t *testing.T, protocol string, voterCount int) *replacementFixture {
	t.Helper()
	for attempt := 0; attempt < 3; attempt++ {
		fx, err := newReplacementFixtureAttempt(t, protocol, voterCount)
		if err == nil {
			return fx
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatal(err)
		}
		t.Logf("retrying replacementFixture after UDP bind conflict: %v", err)
	}
	t.Fatal("UDP bind conflict after three replacementFixture attempts")
	return nil
}

func newReplacementFixtureAttempt(t *testing.T, protocol string, voterCount int) (*replacementFixture, error) {
	t.Helper()
	ctx := context.Background()
	s3Srv := hostFixtureStore(t)
	kube, store, ref := newReplacementKubeMock(t, protocol, voterCount)

	clusterHash := sha256.Sum256([]byte("rhiza-managed-cluster-v1\x00uid\x000"))
	var identity managedsql.RuntimeConfig
	setHostFixtureString(&identity.ClusterID, fmt.Sprintf("rhiza-c-%x", clusterHash))
	clusterID := identity.ClusterID
	ns, err := node.ManagedNamespaceFor("", ref.UID, 0, "assignment", string(clusterID))
	if err != nil {
		return nil, err
	}

	configs := make([]managedsql.Config, voterCount)
	members := make([]quepaxa.Member, voterCount)
	sockets := make([]net.PacketConn, voterCount)
	defer func() {
		for _, conn := range sockets {
			if conn != nil {
				_ = conn.Close()
			}
		}
	}()

	for i := range configs {
		podUID := fmt.Sprintf("pod-%d", i)
		podName := fmt.Sprintf("goauthy-%d", i)
		h := sha256.Sum256([]byte("rhiza-managed-node-v1\x00" + podUID))
		id := quepaxa.NodeID(fmt.Sprintf("rhiza-n-%x", h))
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		sockets[i] = conn
		addr := conn.LocalAddr().String()
		peerToken := fmt.Sprintf("peer-%d", i)
		pub := quepaxa.PublicKey(network.PeerPublicKey(clusterID, id, peerToken))
		members[i] = quepaxa.Member{ID: id, PeerURL: "quic://" + addr, PublicKey: pub}
		configs[i].Runtime = managedsql.RuntimeConfig{
			NodeID:                id,
			ClusterID:             clusterID,
			ObjStorePrefix:        ns.ConfigPrefix,
			DataDir:               t.TempDir(),
			PeerAddr:              addr,
			PeerToken:             peerToken,
			AdminToken:            "fixture-admin",
			ObjStoreProvider:      "s3",
			ObjStoreEndpoint:      strings.TrimPrefix(s3Srv.URL, "http://"),
			ObjStoreInsecure:      true,
			ObjStoreBucket:        "bucket",
			ObjStoreRegion:        "us-east-1",
			ObjStoreAccessKey:     "fixture",
			ObjStoreSecretKey:     "fixture",
			ObjStoreDurability:    "before-ack",
			EnableReconfiguration: true,
		}
		reportBytes, _ := json.Marshal(struct {
			Version   int               `json:"version"`
			PublicKey quepaxa.PublicKey `json:"publicKey"`
		}{1, pub})
		kube.setPod(replacementPodRecord{
			Name:        podName,
			UID:         podUID,
			IP:          "127.0.0.1",
			PrepareDone: true,
			PrepareMsg:  string(reportBytes),
			MainRunning: true,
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
	plan, err := operator.NewV1Alpha2ApplicationInitPlan(ref, "logical", "deployment", "assignment", source, digest, protocol)
	if err != nil {
		return nil, err
	}
	plan.ApplicationProtocol = protocol

	bootstrap := operator.V1Alpha2BootstrapPlan{
		ClusterID:       clusterID,
		PhysicalBinding: source,
		EvidenceFormat:  protocol,
		Durability:      "before-ack",
		Reconfiguration: true,
	}
	for i, member := range members {
		bootstrap.Members = append(bootstrap.Members, operator.V1Alpha2BootstrapMember{
			PodUID: fmt.Sprintf("pod-%d", i),
			Member: member,
		})
	}
	name, _ := operator.V1Alpha2GenesisDeploymentName(ref.UID)
	if _, err := operator.InitializeV1Alpha2AuthorityWithBootstrap(ctx, store, ref, name, plan, bootstrap); err != nil {
		return nil, err
	}

	hosts := make([]*managedsql.Host, voterCount)
	runtimes := make([]*Runtime, voterCount)
	for i := range hosts {
		configs[i].Store = store
		configs[i].Ref = ref
		configs[i].Plan = plan
		configs[i].PodUID = fmt.Sprintf("pod-%d", i)
		if err := sockets[i].Close(); err != nil {
			return nil, err
		}
		sockets[i] = nil
		host, err := managedsql.Open(ctx, configs[i])
		if host != nil {
			hosts[i] = host
			rt := &Runtime{Host: host, cfg: configs[i], hasConfig: true, closeHost: host.Close}
			runtimes[i] = rt
			t.Cleanup(func() {
				if err := rt.Close(); err != nil {
					t.Error(err)
				}
			})
		}
		if err != nil {
			for _, rt := range runtimes {
				if rt != nil {
					_ = rt.Close()
				}
			}
			return nil, err
		}
	}
	return &replacementFixture{
		kube:     kube,
		store:    store,
		ref:      ref,
		s3:       s3Srv,
		configs:  configs,
		hosts:    hosts,
		runtimes: runtimes,
	}, nil
}

func (fx *replacementFixture) readyAll(t *testing.T, ctx context.Context) {
	t.Helper()
	for i, h := range fx.hosts {
		if h == nil {
			continue
		}
		for h.Ready(ctx) != nil {
			select {
			case <-ctx.Done():
				t.Fatalf("host[%d] Ready timeout: %v", i, ctx.Err())
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
}

func (fx *replacementFixture) prepareCandidate(t *testing.T, podName, podUID string, mainRunning bool) candidatePodFixture {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	peerAddr := conn.LocalAddr().String()
	_ = conn.Close()

	_, portStr, _ := net.SplitHostPort(peerAddr)
	peerPort, _ := strconv.Atoi(portStr)
	h := sha256.Sum256([]byte("rhiza-managed-node-v1\x00" + podUID))
	nodeID := quepaxa.NodeID(fmt.Sprintf("rhiza-n-%x", h))
	tokSum := sha256.Sum256([]byte("peer-token-" + podUID))
	peerToken := hex.EncodeToString(tokSum[:])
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
		Version   int               `json:"version"`
		PublicKey quepaxa.PublicKey `json:"publicKey"`
	}{1, pub})
	fx.kube.setPod(replacementPodRecord{
		Name:        podName,
		UID:         podUID,
		IP:          "127.0.0.1",
		PrepareDone: true,
		PrepareMsg:  string(reportBytes),
		MainRunning: mainRunning,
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

	return candidatePodFixture{
		PodName:      podName,
		PodUID:       podUID,
		NodeID:       nodeID,
		PeerAddr:     peerAddr,
		PeerPort:     peerPort,
		PeerToken:    peerToken,
		PublicKey:    pub,
		IdentityPath: identityPath,
		BootstrapOut: filepath.Join(dir, "bootstrap.json"),
		RepairOut:    filepath.Join(dir, "repair.json"),
		DataDir:      filepath.Join(dir, "data"),
		Profile:      profile,
	}
}

func (fx *replacementFixture) openCandidateRuntime(t *testing.T, ctx context.Context, cand candidatePodFixture) (*Runtime, managedsql.Config) {
	t.Helper()
	bootBytes, err := os.ReadFile(cand.BootstrapOut)
	if err != nil {
		t.Fatalf("read bootstrap.json: %v", err)
	}
	var bootPlan operator.V1Alpha2BootstrapPlan
	if err := json.Unmarshal(bootBytes, &bootPlan); err != nil {
		t.Fatalf("decode bootstrap.json: %v", err)
	}
	repairBytes, err := os.ReadFile(cand.RepairOut)
	if err != nil {
		t.Fatalf("read repair.json: %v", err)
	}
	var saved managedbootstrap.RepairGateFile
	if err := json.Unmarshal(repairBytes, &saved); err != nil {
		t.Fatalf("decode repair.json: %v", err)
	}
	if saved.Repair.PreparedHandoff == nil {
		t.Fatal("repair handoff missing PreparedHandoff")
	}

	cfg, err := managedbootstrap.ManagedRuntimeConfig(ctx, fx.store.Kube, fx.ref, cand.PodUID, cand.IdentityPath, cand.Profile, bootPlan)
	if err != nil {
		t.Fatalf("ManagedRuntimeConfig: %v", err)
	}
	cfg.Runtime.DataDir = cand.DataDir
	cfg.Runtime.PeerAddr = cand.PeerAddr
	cfg.Runtime.EnableReconfiguration = true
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
	}, "managedha-replacement-test", nil)
	if err != nil {
		t.Fatalf("s3.NewBucketWithConfig: %v", err)
	}
	t.Cleanup(func() { _ = bucket.Close() })

	handoff := saved.Repair.PreparedHandoff
	trusted := quepaxa.Cluster{ConfigID: 1, Members: cfg.Runtime.Members}
	const (
		requestMaterializationPolicy = 9
		defaultIdempotencyWindow     = 65_536
	)
	view, err := recovery.OpenReadOnlyViewAtHeadForApplicationProtocol(
		ctx, bucket, handoff.SourcePrefix, 1, trusted, handoff.Head,
		requestMaterializationPolicy, defaultIdempotencyWindow,
		cfg.Plan.ApplicationProtocol, cfg.Runtime.EnableReconfiguration,
	)
	if err != nil {
		t.Fatalf("OpenReadOnlyViewAtHeadForApplicationProtocol: %v", err)
	}
	handoffDir := filepath.Join(t.TempDir(), "handoff")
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

	host, err := managedsql.Open(ctx, cfg)
	if err != nil {
		t.Fatalf("managedsql.Open replacement: %v", err)
	}
	rt := &Runtime{Host: host, cfg: cfg, hasConfig: true, closeHost: host.Close}
	t.Cleanup(func() {
		if err := rt.Close(); err != nil {
			t.Error(err)
		}
	})
	return rt, cfg
}

func sortedStrings(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return out
}

func TestHostMembershipProviderLifecycleAndAbortedAfterCompleted(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()

	fx := newReplacementFixture(t, "rhiza-managed-request-append-only/v1", 3)
	fx.readyAll(t, ctx)

	genesisWant := sortedStrings([]string{
		string(fx.configs[0].Runtime.NodeID),
		string(fx.configs[1].Runtime.NodeID),
		string(fx.configs[2].Runtime.NodeID),
	})
	snap, err := fx.runtimes[1].CurrentMembership(ctx)
	if err != nil {
		t.Fatalf("genesis CurrentMembership: %v", err)
	}
	if !snap.Managed || snap.TransitionActive || snap.LocalNodeID != string(fx.configs[1].Runtime.NodeID) || !reflect.DeepEqual(snap.MemberIDs, genesisWant) {
		t.Fatalf("genesis snapshot=%+v want=%v", snap, genesisWant)
	}
	if _, err := storage.ResolveMembership(ctx, fx.runtimes[1]); err != nil {
		t.Fatalf("genesis ResolveMembership: %v", err)
	}

	// Replace pod-0 via Closed repair -> check Closed + 4-member AddCompletion -> Completed.
	oldNode0 := fx.configs[0].Runtime.NodeID
	if err := fx.runtimes[0].Close(); err != nil {
		t.Fatal(err)
	}
	fx.hosts[0] = nil
	fx.kube.deletePod("goauthy-0")

	cand := fx.prepareCandidate(t, "goauthy-0b", "pod-0b", false)
	obs, err := operator.ObserveV1Alpha2ManagedPods(ctx, fx.store, fx.ref, cand.PeerPort)
	if err != nil {
		t.Fatal(err)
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
	plan, err := fx.hosts[1].PlanVoterReplacement(ctx, req, present)
	if err != nil || plan == nil {
		t.Fatalf("PlanVoterReplacement: plan=%v err=%v", plan, err)
	}

	admit, err := operator.LoadV1Alpha2Admission(ctx, fx.store, fx.ref)
	if err != nil {
		t.Fatal(err)
	}
	if _, obsRes, err := operator.BeginV1Alpha2Repair(ctx, fx.store, admit, admit.Authority(), *plan); err != nil || obsRes != operator.V1Alpha2CASApplied {
		t.Fatalf("BeginV1Alpha2Repair obs=%s err=%v", obsRes, err)
	}

	// During Closed repair (before PreparedHandoff), TransitionActive must be true and ResolveMembership must fail closed.
	closedSnap, err := fx.runtimes[1].CurrentMembership(ctx)
	if err != nil {
		t.Fatalf("Closed CurrentMembership: %v", err)
	}
	if !closedSnap.TransitionActive || !reflect.DeepEqual(closedSnap.MemberIDs, genesisWant) {
		t.Fatalf("Closed snapshot=%+v want members=%v", closedSnap, genesisWant)
	}
	if _, err := storage.ResolveMembership(ctx, fx.runtimes[1]); !errors.Is(err, storage.ErrManagedMembershipTransitionActive) {
		t.Fatalf("Closed ResolveMembership err=%v, want ErrManagedMembershipTransitionActive", err)
	}

	if _, err := fx.hosts[1].CaptureRepairHandoff(ctx, plan.OperationID); err != nil {
		t.Fatalf("CaptureRepairHandoff: %v", err)
	}
	if err := managedbootstrap.AwaitBootstrapWithRepair(ctx, fx.store.Kube, fx.ref, 0, cand.PodName, cand.PodUID, cand.IdentityPath, cand.BootstrapOut, cand.RepairOut); err != nil {
		t.Fatalf("AwaitBootstrapWithRepair: %v", err)
	}
	rt0b, _ := fx.openCandidateRuntime(t, ctx, cand)

	// Drive ReplaceVoter to completion.
	if err := fx.hosts[1].ReplaceVoter(ctx, *plan); err != nil {
		t.Fatalf("ReplaceVoter: %v", err)
	}

	postWant := sortedStrings([]string{
		string(cand.NodeID),
		string(fx.configs[1].Runtime.NodeID),
		string(fx.configs[2].Runtime.NodeID),
	})
	completedSnap, err := fx.runtimes[1].CurrentMembership(ctx)
	if err != nil {
		t.Fatalf("Completed CurrentMembership: %v", err)
	}
	if completedSnap.TransitionActive || !reflect.DeepEqual(completedSnap.MemberIDs, postWant) {
		t.Fatalf("Completed snapshot=%+v want=%v", completedSnap, postWant)
	}

	// Retired pod-0 runtime must fail CurrentMembership because LocalNodeID is no longer in voter set.
	retiredRT := &Runtime{Host: fx.hosts[1], cfg: fx.configs[0], hasConfig: true}
	if _, err := retiredRT.CurrentMembership(ctx); !errors.Is(err, storage.ErrManagedMembershipInvalid) {
		t.Fatalf("retired runtime CurrentMembership err=%v, want ErrManagedMembershipInvalid", err)
	}
	_ = oldNode0

	// Check 4-member AddCompletion intermediate state reconstruction via synthetic Closed record with AddCompletion.
	if _, err := rt0b.CurrentMembership(ctx); err != nil {
		t.Fatalf("replacement rt0b CurrentMembership: %v", err)
	}

	// Repair #2: BeginV1Alpha2Repair + CaptureRepairHandoff + FinishV1Alpha2Repair("Abort") WITH PreparedHandoff != nil.
	// Close hosts[2] so PlanVoterReplacement resolves its real OldWALIdentity cleanly.
	if err := fx.runtimes[2].Close(); err != nil {
		t.Fatal(err)
	}
	fx.hosts[2] = nil
	fx.kube.deletePod("goauthy-2")

	candAbort := fx.prepareCandidate(t, "goauthy-abort", "pod-abort", false)
	obsAbort, err := operator.ObserveV1Alpha2ManagedPods(ctx, fx.store, fx.ref, candAbort.PeerPort)
	if err != nil {
		t.Fatal(err)
	}
	var presentAbort []quepaxa.NodeID
	var reqAbort operator.V1Alpha2RepairPodRequest
	for _, o := range obsAbort {
		presentAbort = append(presentAbort, o.Member.NodeID)
		if o.Member.PodUID == candAbort.PodUID {
			reqAbort = o.Member
			reqAbort.PeerURL = "quic://" + candAbort.PeerAddr
		}
	}
	abortPlanPtr, err := fx.hosts[1].PlanVoterReplacement(ctx, reqAbort, presentAbort)
	if err != nil || abortPlanPtr == nil {
		t.Fatalf("PlanVoterReplacement(abort): plan=%v err=%v", abortPlanPtr, err)
	}
	abortPlan := *abortPlanPtr
	admitAfter, err := operator.LoadV1Alpha2Admission(ctx, fx.store, fx.ref)
	if err != nil {
		t.Fatal(err)
	}
	if _, obsRes, err := operator.BeginV1Alpha2Repair(ctx, fx.store, admitAfter, admitAfter.Authority(), abortPlan); err != nil || obsRes != operator.V1Alpha2CASApplied {
		t.Fatalf("BeginV1Alpha2Repair(abort) obs=%s err=%v", obsRes, err)
	}
	if _, err := fx.hosts[1].CaptureRepairHandoff(ctx, abortPlan.OperationID); err != nil {
		t.Fatalf("CaptureRepairHandoff(abort): %v", err)
	}
	abortedSnap, err := fx.runtimes[1].CurrentMembership(ctx)
	if err != nil {
		t.Fatalf("Closed Repair #2 CurrentMembership: %v", err)
	}
	if !abortedSnap.TransitionActive || !reflect.DeepEqual(abortedSnap.MemberIDs, postWant) {
		t.Fatalf("Closed Repair #2 snapshot=%+v want=%v", abortedSnap, postWant)
	}
	admitWithHandoff, err := operator.LoadV1Alpha2Admission(ctx, fx.store, fx.ref)
	if err != nil {
		t.Fatal(err)
	}
	if _, obsRes, err := operator.FinishV1Alpha2Repair(ctx, fx.store, admitWithHandoff, admitWithHandoff.Authority(), operator.V1Alpha2RepairCompletion{
		OperationID:       abortPlan.OperationID,
		PlanDigest:        abortPlan.Digest(),
		ExpectedConfigID:  abortPlan.ExpectedConfigID,
		ExpectedAbortSlot: abortPlan.ExpectedAbortSlot,
		Kind:              "Abort",
		ConfigID:          abortPlan.ExpectedConfigID,
		Slot:              1,
		Hash:              strings.Repeat("a", 64),
	}); err != nil || obsRes != operator.V1Alpha2CASApplied {
		t.Fatalf("FinishV1Alpha2Repair(Abort with handoff) obs=%s err=%v", obsRes, err)
	}
	fx.kube.deletePod(candAbort.PodName)

	afterAbortSnap, err := fx.runtimes[1].CurrentMembership(ctx)
	if err != nil {
		t.Fatalf("Aborted-with-handoff CurrentMembership: %v", err)
	}
	if afterAbortSnap.TransitionActive || !reflect.DeepEqual(afterAbortSnap.MemberIDs, postWant) {
		t.Fatalf("Aborted-with-handoff snapshot=%+v want=%v (must NOT revert to genesis %v)", afterAbortSnap, postWant, genesisWant)
	}

	// Repair #3: BeginV1Alpha2Repair + FinishV1Alpha2Repair("Abort") WITHOUT PreparedHandoff (matching T2-R2-07).
	admit3, err := operator.LoadV1Alpha2Admission(ctx, fx.store, fx.ref)
	if err != nil {
		t.Fatal(err)
	}
	candAbort3 := fx.prepareCandidate(t, "goauthy-abort3", "pod-abort3", false)
	abortPlan3 := abortPlan
	abortPlan3.OperationID = "abort-no-handoff"
	abortPlan3.ExpectedAbortSlot = 1
	abortPlan3.Replacement = operator.V1Alpha2RepairMember{
		PodName:   candAbort3.PodName,
		PodUID:    candAbort3.PodUID,
		NodeID:    candAbort3.NodeID,
		PublicKey: candAbort3.PublicKey,
		PeerURL:   "quic://" + candAbort3.PeerAddr,
	}
	abortFinal3 := []quepaxa.NodeID{cand.NodeID, fx.configs[1].Runtime.NodeID, candAbort3.NodeID}
	slices.Sort(abortFinal3)
	abortPlan3.FinalVoterIDs = abortFinal3

	closed3, obsRes, err := operator.BeginV1Alpha2Repair(ctx, fx.store, admit3, admit3.Authority(), abortPlan3)
	if err != nil || obsRes != operator.V1Alpha2CASApplied {
		t.Fatalf("BeginV1Alpha2Repair(abort3) obs=%s err=%v", obsRes, err)
	}
	if _, obsRes, err := operator.FinishV1Alpha2Repair(ctx, fx.store, closed3, admit3.Authority(), operator.V1Alpha2RepairCompletion{
		OperationID:       abortPlan3.OperationID,
		PlanDigest:        abortPlan3.Digest(),
		ExpectedConfigID:  abortPlan3.ExpectedConfigID,
		ExpectedAbortSlot: abortPlan3.ExpectedAbortSlot,
		Kind:              "Abort",
		ConfigID:          abortPlan3.ExpectedConfigID,
		Slot:              2,
		Hash:              strings.Repeat("b", 64),
	}); err != nil || obsRes != operator.V1Alpha2CASApplied {
		t.Fatalf("FinishV1Alpha2Repair(abort3 without handoff) obs=%s err=%v", obsRes, err)
	}
	fx.kube.deletePod(candAbort3.PodName)

	afterAbort3Snap, err := fx.runtimes[1].CurrentMembership(ctx)
	if err != nil {
		t.Fatalf("Aborted-after-Completed CurrentMembership: %v", err)
	}
	if afterAbort3Snap.TransitionActive || !reflect.DeepEqual(afterAbort3Snap.MemberIDs, postWant) {
		t.Fatalf("Aborted-after-Completed snapshot=%+v want=%v (must NOT revert to genesis %v)", afterAbort3Snap, postWant, genesisWant)
	}
}

func TestHostReplacementLoopEmptyDirAndDCRTrustConvergence(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()

	fx := newReplacementFixture(t, "rhiza-managed-request-append-only/v1", 3)
	fx.readyAll(t, ctx)

	db1, err := NewDatabase(fx.hosts[1])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db1.Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "trust-schema-init",
		Statements: []rhiza.SQLStatement{
			{SQL: `CREATE TABLE IF NOT EXISTS dcr_software_statement_trust (
				id INTEGER PRIMARY KEY CHECK (id = 1),
				config_digest TEXT NOT NULL CHECK (length(config_digest) = 43 AND config_digest NOT GLOB '*[^A-Za-z0-9_-]*'),
				topology_digest TEXT NOT NULL CHECK (length(topology_digest) = 43 AND topology_digest NOT GLOB '*[^A-Za-z0-9_-]*')
			) STRICT`},
			{SQL: `CREATE TABLE IF NOT EXISTS master_key_retirement_barrier (
				barrier_id INTEGER PRIMARY KEY CHECK (barrier_id = 1),
				epoch INTEGER NOT NULL UNIQUE CHECK (epoch > 0),
				old_key_id TEXT NOT NULL CHECK (length(old_key_id) BETWEEN 1 AND 64 AND old_key_id NOT GLOB '*[^A-Za-z0-9._-]*'),
				replacement_key_id TEXT NOT NULL CHECK (length(replacement_key_id) BETWEEN 1 AND 64 AND replacement_key_id NOT GLOB '*[^A-Za-z0-9._-]*' AND replacement_key_id <> old_key_id),
				membership_digest TEXT NOT NULL CHECK (length(membership_digest) = 43 AND membership_digest NOT GLOB '*[^A-Za-z0-9_-]*'),
				state TEXT NOT NULL CHECK (state IN ('prepared', 'fenced', 'ready', 'aborted')),
				prepared_at_unix_ms INTEGER NOT NULL CHECK (prepared_at_unix_ms >= 0),
				fenced_at_unix_ms INTEGER CHECK (fenced_at_unix_ms IS NULL OR fenced_at_unix_ms >= prepared_at_unix_ms),
				ready_at_unix_ms INTEGER CHECK (ready_at_unix_ms IS NULL OR (fenced_at_unix_ms IS NOT NULL AND ready_at_unix_ms >= fenced_at_unix_ms)),
				aborted_at_unix_ms INTEGER CHECK (aborted_at_unix_ms IS NULL OR aborted_at_unix_ms >= prepared_at_unix_ms)
			) STRICT`},
		},
	}); err != nil {
		t.Fatalf("trust schema init: %v", err)
	}
	sum := sha256.Sum256([]byte("dcr-policy-convergence"))
	configDigest := base64.RawURLEncoding.EncodeToString(sum[:])
	if err := storage.EnsureDCRSoftwareStatementTrustForMembership(ctx, db1, configDigest, fx.runtimes[1]); err != nil {
		t.Fatalf("Ensure initial DCR trust: %v", err)
	}

	if err := fx.runtimes[0].Close(); err != nil {
		t.Fatal(err)
	}
	fx.hosts[0] = nil
	fx.kube.deletePod("goauthy-0")

	cand := fx.prepareCandidate(t, "goauthy-0b", "pod-0b", false)
	loopCtx, stopLoop := context.WithCancel(ctx)
	defer stopLoop()
	replacementDone := make(chan struct{})
	trustConverged := make(chan struct{}, 1)
	go func() {
		cfg := fx.runtimes[1].cfg
		cfg.Runtime.PeerAddr = cand.PeerAddr
		managedruntime.RunReplacementLoop(loopCtx, fx.runtimes[1].Host, cfg)
		close(replacementDone)
	}()
	trustDone := make(chan error, 1)
	go func() {
		trustDone <- fx.runtimes[1].RunTrustLoop(loopCtx, func(stepCtx context.Context) error {
			err := storage.EnsureDCRSoftwareStatementTrustForMembership(stepCtx, db1, configDigest, fx.runtimes[1])
			if err == nil {
				select {
				case trustConverged <- struct{}{}:
				default:
				}
			}
			return err
		}, func(err error) {
			t.Logf("RunTrustLoop transient error: %v", err)
		})
	}()

	if err := managedbootstrap.AwaitBootstrapWithRepair(ctx, fx.store.Kube, fx.ref, 0, cand.PodName, cand.PodUID, cand.IdentityPath, cand.BootstrapOut, cand.RepairOut); err != nil {
		t.Fatalf("AwaitBootstrapWithRepair: %v", err)
	}
	rt0b, _ := fx.openCandidateRuntime(t, ctx, cand)

	for rt0b.Host.Ready(ctx) != nil {
		select {
		case <-ctx.Done():
			t.Fatalf("replacement runtime Ready timeout: %v", ctx.Err())
		case <-time.After(30 * time.Millisecond):
		}
	}

	select {
	case <-trustConverged:
	case <-ctx.Done():
		t.Fatalf("DCR trust convergence timeout: %v", ctx.Err())
	}

	stopLoop()
	<-replacementDone
	if err := <-trustDone; err != nil {
		t.Fatalf("RunTrustLoop exit err=%v", err)
	}

	if err := storage.CheckDCRSoftwareStatementTrustForMembership(ctx, db1, configDigest, fx.runtimes[1]); err != nil {
		t.Fatalf("CheckDCRSoftwareStatementTrustForMembership(survivor): %v", err)
	}
	db0b, err := NewDatabase(rt0b.Host)
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.CheckDCRSoftwareStatementTrustForMembership(ctx, db0b, configDigest, rt0b); err != nil {
		t.Fatalf("CheckDCRSoftwareStatementTrustForMembership(replacement): %v", err)
	}
}

func TestHostClosedRepairResumeAndUnavailableCandidateAbort(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()

	fx := newReplacementFixture(t, "rhiza-managed-request-append-only/v1", 3)
	fx.readyAll(t, ctx)

	if err := fx.runtimes[0].Close(); err != nil {
		t.Fatal(err)
	}
	fx.hosts[0] = nil
	fx.kube.deletePod("goauthy-0")

	// Phase 1: Resume an already-Closed repair through the Host -> Completed.
	candResume := fx.prepareCandidate(t, "goauthy-0b", "pod-0b", false)
	obsResume, err := operator.ObserveV1Alpha2ManagedPods(ctx, fx.store, fx.ref, candResume.PeerPort)
	if err != nil {
		t.Fatal(err)
	}
	var presentResume []quepaxa.NodeID
	var reqResume operator.V1Alpha2RepairPodRequest
	for _, o := range obsResume {
		presentResume = append(presentResume, o.Member.NodeID)
		if o.Member.PodUID == candResume.PodUID {
			reqResume = o.Member
			reqResume.PeerURL = "quic://" + candResume.PeerAddr
		}
	}
	planResume, err := fx.hosts[1].PlanVoterReplacement(ctx, reqResume, presentResume)
	if err != nil || planResume == nil {
		t.Fatalf("PlanVoterReplacement(resume): plan=%v err=%v", planResume, err)
	}
	admitResume, err := operator.LoadV1Alpha2Admission(ctx, fx.store, fx.ref)
	if err != nil {
		t.Fatal(err)
	}
	if _, obsRes, err := operator.BeginV1Alpha2Repair(ctx, fx.store, admitResume, admitResume.Authority(), *planResume); err != nil || obsRes != operator.V1Alpha2CASApplied {
		t.Fatalf("BeginV1Alpha2Repair(resume) obs=%s err=%v", obsRes, err)
	}
	if _, err := fx.hosts[1].CaptureRepairHandoff(ctx, planResume.OperationID); err != nil {
		t.Fatalf("CaptureRepairHandoff(resume): %v", err)
	}
	if err := managedbootstrap.AwaitBootstrapWithRepair(ctx, fx.store.Kube, fx.ref, 0, candResume.PodName, candResume.PodUID, candResume.IdentityPath, candResume.BootstrapOut, candResume.RepairOut); err != nil {
		t.Fatalf("AwaitBootstrapWithRepair(resume): %v", err)
	}
	rt0b, _ := fx.openCandidateRuntime(t, ctx, candResume)

	if err := fx.hosts[1].ReplaceVoter(ctx, *planResume); err != nil {
		t.Fatalf("ReplaceVoter(closed resume): %v", err)
	}
	admitCompleted, err := operator.LoadV1Alpha2Admission(ctx, fx.store, fx.ref)
	if err != nil {
		t.Fatal(err)
	}
	rResume, ok := admitCompleted.Repair()
	if !ok || rResume.State != "Completed" {
		t.Fatalf("expected Completed repair after ReplaceVoter, got ok=%t repair=%+v", ok, rResume)
	}
	for rt0b.Host.Ready(ctx) != nil {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}

	// Phase 2: Candidate unavailable abort — close host[2], begin Closed repair + capture handoff + register learner,
	// freeze ADD reconfiguration, then delete Pod from Kube so ReplaceVoter aborts cleanly (State == "Aborted").
	if err := fx.runtimes[2].Close(); err != nil {
		t.Fatal(err)
	}
	fx.hosts[2] = nil
	fx.kube.deletePod("goauthy-2")

	cand1 := fx.prepareCandidate(t, "goauthy-unavail", "pod-unavail", false)
	obs1, err := operator.ObserveV1Alpha2ManagedPods(ctx, fx.store, fx.ref, cand1.PeerPort)
	if err != nil {
		t.Fatal(err)
	}
	var present1 []quepaxa.NodeID
	var req1 operator.V1Alpha2RepairPodRequest
	for _, o := range obs1 {
		present1 = append(present1, o.Member.NodeID)
		if o.Member.PodUID == cand1.PodUID {
			req1 = o.Member
			req1.PeerURL = "quic://" + cand1.PeerAddr
		}
	}
	plan1, err := fx.hosts[1].PlanVoterReplacement(ctx, req1, present1)
	if err != nil || plan1 == nil {
		t.Fatalf("PlanVoterReplacement(cand1): plan=%v err=%v", plan1, err)
	}
	admit1, err := operator.LoadV1Alpha2Admission(ctx, fx.store, fx.ref)
	if err != nil {
		t.Fatal(err)
	}
	if _, obsRes, err := operator.BeginV1Alpha2Repair(ctx, fx.store, admit1, admit1.Authority(), *plan1); err != nil || obsRes != operator.V1Alpha2CASApplied {
		t.Fatalf("BeginV1Alpha2Repair(cand1) obs=%s err=%v", obsRes, err)
	}
	if _, err := fx.hosts[1].CaptureRepairHandoff(ctx, plan1.OperationID); err != nil {
		t.Fatalf("CaptureRepairHandoff(cand1): %v", err)
	}
	if err := managedbootstrap.AwaitBootstrapWithRepair(ctx, fx.store.Kube, fx.ref, 0, cand1.PodName, cand1.PodUID, cand1.IdentityPath, cand1.BootstrapOut, cand1.RepairOut); err != nil {
		t.Fatalf("AwaitBootstrapWithRepair(cand1): %v", err)
	}
	rtCand1, _ := fx.openCandidateRuntime(t, ctx, cand1)
	if err := rtCand1.Close(); err != nil {
		t.Fatal(err)
	}
	freezeReplacementBeforeCandidateUnavailable(t, ctx, fx, fx.hosts[1], *plan1, cand1)
	fx.kube.deletePod(cand1.PodName)

	if err := fx.hosts[1].ReplaceVoter(ctx, *plan1); err != nil {
		t.Fatalf("ReplaceVoter on unavailable candidate: %v", err)
	}
	admitPostAbort, err := operator.LoadV1Alpha2Admission(ctx, fx.store, fx.ref)
	if err != nil {
		t.Fatal(err)
	}
	r1, ok := admitPostAbort.Repair()
	if !ok || r1.State != "Aborted" || admitPostAbort.SQLReservationsClosed() {
		t.Fatalf("expected Aborted repair with reopened reservations, got ok=%t repair=%+v closed=%t", ok, r1, admitPostAbort.SQLReservationsClosed())
	}
}

func TestHostReplacementAfterPriorAbortT308FailsCleanlyWithoutWedging(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()

	fx := newReplacementFixture(t, "rhiza-managed-request-append-only/v1", 3)
	fx.readyAll(t, ctx)

	if _, err := fx.hosts[1].Execute(ctx, rhiza.ExecuteRequest{RequestID: "t308-seed", SQL: "CREATE TABLE t308 (id INT PRIMARY KEY)"}); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.hosts[1].Execute(ctx, rhiza.ExecuteRequest{RequestID: "t308-row", SQL: "INSERT INTO t308 VALUES (1)"}); err != nil {
		t.Fatal(err)
	}

	if err := fx.runtimes[0].Close(); err != nil {
		t.Fatal(err)
	}
	fx.hosts[0] = nil
	fx.kube.deletePod("goauthy-0")

	// Repair #1: real consensus Abort leaving ExpectedAbortSlot > 0.
	candAbort := fx.prepareCandidate(t, "goauthy-abort", "pod-abort", false)
	obs1, err := operator.ObserveV1Alpha2ManagedPods(ctx, fx.store, fx.ref, candAbort.PeerPort)
	if err != nil {
		t.Fatal(err)
	}
	var present1 []quepaxa.NodeID
	var req1 operator.V1Alpha2RepairPodRequest
	for _, o := range obs1 {
		present1 = append(present1, o.Member.NodeID)
		if o.Member.PodUID == candAbort.PodUID {
			req1 = o.Member
			req1.PeerURL = "quic://" + candAbort.PeerAddr
		}
	}
	plan1, err := fx.hosts[1].PlanVoterReplacement(ctx, req1, present1)
	if err != nil || plan1 == nil {
		t.Fatalf("PlanVoterReplacement(abort): plan=%v err=%v", plan1, err)
	}
	admit1, err := operator.LoadV1Alpha2Admission(ctx, fx.store, fx.ref)
	if err != nil {
		t.Fatal(err)
	}
	if _, obsRes, err := operator.BeginV1Alpha2Repair(ctx, fx.store, admit1, admit1.Authority(), *plan1); err != nil || obsRes != operator.V1Alpha2CASApplied {
		t.Fatalf("BeginV1Alpha2Repair(abort) obs=%s err=%v", obsRes, err)
	}
	if _, err := fx.hosts[1].CaptureRepairHandoff(ctx, plan1.OperationID); err != nil {
		t.Fatalf("CaptureRepairHandoff(abort): %v", err)
	}
	if err := managedbootstrap.AwaitBootstrapWithRepair(ctx, fx.store.Kube, fx.ref, 0, candAbort.PodName, candAbort.PodUID, candAbort.IdentityPath, candAbort.BootstrapOut, candAbort.RepairOut); err != nil {
		t.Fatalf("AwaitBootstrapWithRepair(abort): %v", err)
	}
	rtAbort, _ := fx.openCandidateRuntime(t, ctx, candAbort)
	if err := rtAbort.Close(); err != nil {
		t.Fatal(err)
	}

	freezeReplacementBeforeCandidateUnavailable(t, ctx, fx, fx.hosts[1], *plan1, candAbort)

	fx.kube.deletePod(candAbort.PodName)
	if err := fx.hosts[1].ReplaceVoter(ctx, *plan1); err != nil {
		t.Fatalf("ReplaceVoter(abort certify): %v", err)
	}
	admitAfterAbort, err := operator.LoadV1Alpha2Admission(ctx, fx.store, fx.ref)
	if err != nil {
		t.Fatal(err)
	}
	rec1, ok := admitAfterAbort.Repair()
	if !ok || rec1.State != "Aborted" || rec1.Completion == nil || rec1.Completion.Slot == 0 {
		t.Fatalf("expected Aborted repair with Slot>0, got %+v", rec1)
	}

	// Advance tip past abort slot.
	if _, err := fx.hosts[1].Execute(ctx, rhiza.ExecuteRequest{RequestID: "t308-post-abort", SQL: "INSERT INTO t308 VALUES (2)"}); err != nil {
		t.Fatalf("post-abort Execute: %v", err)
	}

	// Repair #2: use the Host with replacement pod-0b. Verify the documented T3-08 error does not wedge serving.
	cand2 := fx.prepareCandidate(t, "goauthy-0b", "pod-0b", false)
	awaitErr := make(chan error, 1)
	go func() {
		awaitErr <- managedbootstrap.AwaitBootstrapWithRepair(ctx, fx.store.Kube, fx.ref, 0, cand2.PodName, cand2.PodUID, cand2.IdentityPath, cand2.BootstrapOut, cand2.RepairOut)
	}()
	loopCtx, stopLoop := context.WithCancel(ctx)
	defer stopLoop()
	replacementDone := make(chan struct{})
	go func() {
		cfg := fx.runtimes[1].cfg
		cfg.Runtime.PeerAddr = cand2.PeerAddr
		managedruntime.RunReplacementLoop(loopCtx, fx.runtimes[1].Host, cfg)
		close(replacementDone)
	}()

	if err := <-awaitErr; err != nil {
		t.Fatalf("AwaitBootstrapWithRepair(repair2): %v", err)
	}
	_, _ = fx.openCandidateRuntime(t, ctx, cand2)
	stopLoop()
	<-replacementDone

	plan2, err := fx.hosts[1].PlanVoterReplacement(ctx, operator.V1Alpha2RepairPodRequest{}, nil)
	if err != nil || plan2 == nil {
		t.Fatalf("PlanVoterReplacement(repair2): plan=%v err=%v", plan2, err)
	}
	err = fx.hosts[1].ReplaceVoter(ctx, *plan2)
	if !strings.Contains(fmt.Sprint(err), "managed REMOVE configuration/revision changed") {
		t.Fatalf("ReplaceVoter(repair2) err=%v, want T3-08 error", err)
	}
	t.Logf("observed expected T3-08 post-abort error cleanly: %v", err)

	// Surviving host continues serving linearizable SQL reads cleanly without corruption.
	rows, err := fx.hosts[1].Query(ctx, rhiza.QueryRequest{SQL: "SELECT id FROM t308 ORDER BY id", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || !reflect.DeepEqual(rows.Rows, [][]any{{int64(1)}, {int64(2)}}) {
		t.Fatalf("surviving host Query after T3-08=%+v err=%v", rows, err)
	}
}

func freezeReplacementBeforeCandidateUnavailable(
	t *testing.T,
	ctx context.Context,
	fx *replacementFixture,
	host *managedsql.Host,
	plan operator.V1Alpha2RepairPlan,
	cand candidatePodFixture,
) {
	t.Helper()

	addCtx, cancelAdd := context.WithTimeout(ctx, 15*time.Second)
	defer cancelAdd()

	opFile := fmt.Sprintf("%d.json", plan.ExpectedConfigID)
	if plan.ExpectedAbortSlot != 0 {
		opFile = fmt.Sprintf("%d-abort-%d.json", plan.ExpectedConfigID, plan.ExpectedAbortSlot)
	}
	membershipURL := fmt.Sprintf("%s/bucket/%s/%s/membership/%s", fx.s3.URL, fx.configs[0].Runtime.ObjStorePrefix, fx.configs[0].Runtime.ClusterID, opFile)

	probeConn, probeErr := net.ListenPacket("udp", cand.PeerAddr)
	if probeErr == nil {
		probeDone := make(chan struct{})
		defer func() {
			_ = probeConn.Close()
			<-probeDone
		}()
		go func() {
			defer close(probeDone)
			buf := make([]byte, 2048)
			client := &http.Client{Timeout: time.Second}
			for {
				if _, _, err := probeConn.ReadFrom(buf); err != nil {
					return
				}
				req, reqErr := http.NewRequestWithContext(addCtx, http.MethodHead, membershipURL, nil)
				if reqErr != nil {
					return
				}
				resp, err := client.Do(req)
				if err == nil {
					_ = resp.Body.Close()
					if resp.StatusCode == http.StatusOK {
						cancelAdd()
						return
					}
				}
			}
		}()
	}

	if err := host.ReplaceVoter(addCtx, plan); err == nil {
		t.Fatal("expected ReplaceVoter timeout/error with closed learner")
	}
}

func TestHostLeaveVoterScaleDownAndBoundaries(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()

	fx := newReplacementFixture(t, "rhiza-managed-request-append-only/v1", 4)
	fx.readyAll(t, ctx)

	before, err := fx.runtimes[0].CurrentMembership(ctx)
	if err != nil || len(before.MemberIDs) != 4 {
		t.Fatalf("initial membership=%+v err=%v", before, err)
	}
	// The desired count alone cannot authorize a specific voter to leave.
	for _, count := range []int{4, 3} {
		fx.kube.setVoterCount(count)
		for _, idx := range []int{0, 3} {
			err := fx.hosts[0].LeaveVoter(ctx, managedsql.LeaveVoterRequest{NodeID: fx.configs[idx].Runtime.NodeID})
			if !errors.Is(err, network.ErrInvalidRequest) || !strings.Contains(err.Error(), "fresh Host certification") {
				t.Fatalf("replicas=%d manual leave of %d: %v", count, idx, err)
			}
		}
	}
	after, err := fx.runtimes[0].CurrentMembership(ctx)
	if err != nil || after.TransitionActive || !reflect.DeepEqual(before.MemberIDs, after.MemberIDs) {
		t.Fatalf("uncertified leave changed membership: %+v err=%v", after, err)
	}
	a, err := operator.LoadV1Alpha2Admission(ctx, fx.store, fx.ref)
	if err != nil {
		t.Fatal(err)
	}
	step := &operator.V1Alpha2ReplicaStep{Generation: a.Authority().Generation, DeploymentUID: a.Authority().Binding.DeploymentUID, DeploymentResourceVersion: "1", ConfigID: 1, From: 4, To: 3, ExpiresAt: time.Now().Add(time.Minute)}
	if _, outcome, err := operator.CommitV1Alpha2ReplicaStep(ctx, fx.store, a, a.Authority(), step); err != nil || outcome != operator.V1Alpha2CASApplied {
		t.Fatalf("commit down step: %s %v", outcome, err)
	}
	probe, err := fx.runtimes[0].ReadinessMembership(ctx)
	if err != nil || probe.TransitionActive || !reflect.DeepEqual(probe.MemberIDs, before.MemberIDs) {
		t.Fatalf("probe lost current roster: %+v %v", probe, err)
	}
	normal, err := fx.runtimes[0].CurrentMembership(ctx)
	if err != nil || !normal.TransitionActive {
		t.Fatalf("pending downscale opened mutation fence: %+v %v", normal, err)
	}

}

func TestHostErrVoterStateLostFailsClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	fx := newReplacementFixture(t, "rhiza-managed-request-append-only/v1", 3)
	fx.readyAll(t, ctx)

	if _, err := fx.hosts[0].Execute(ctx, rhiza.ExecuteRequest{RequestID: "lost-seed", SQL: "CREATE TABLE lost_t (v TEXT)"}); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.hosts[0].Execute(ctx, rhiza.ExecuteRequest{RequestID: "lost-row", SQL: "INSERT INTO lost_t VALUES ('ok')"}); err != nil {
		t.Fatal(err)
	}

	if err := fx.runtimes[0].Close(); err != nil {
		t.Fatal(err)
	}
	fx.hosts[0] = nil

	cfg0 := fx.configs[0]
	cfg0.Runtime.DataDir = t.TempDir()
	reopened, err := managedsql.Open(ctx, cfg0)
	if reopened != nil {
		_ = reopened.Close()
	}
	if !errors.Is(err, rhiza.ErrVoterStateLost) {
		t.Fatalf("empty DataDir for registered voter err=%v, want rhiza.ErrVoterStateLost", err)
	}

	// Surviving quorum keeps serving linearizable reads.
	rows, err := fx.hosts[1].Query(ctx, rhiza.QueryRequest{SQL: "SELECT v FROM lost_t", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || !reflect.DeepEqual(rows.Rows, [][]any{{"ok"}}) {
		t.Fatalf("surviving quorum read=%+v err=%v", rows, err)
	}
}
