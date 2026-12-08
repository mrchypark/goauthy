//go:build integration

package storage_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/mrchypark/rhiza"
)

func TestStandaloneLocalAsyncDurability(t *testing.T) {
	if os.Getenv("GOAUTHY_OBJECT_CONTRACT") != "1" || os.Getenv("GOAUTHY_OBJECT_PROVIDER") != "s3" {
		t.Skip("requires the isolated S3 object-store emulator launcher")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()

	endpoint, err := loopbackObjectEndpoint(os.Getenv("GOAUTHY_OBJECT_ENDPOINT"))
	if err != nil {
		t.Fatal(err)
	}
	if err := waitForObjectStoreEndpoint(ctx, endpoint); err != nil {
		t.Fatalf("wait for loopback S3 emulator: %v", err)
	}
	client, err := minio.New(endpoint.Host, &minio.Options{
		Creds: credentials.NewStaticV4("test", "test", ""), Secure: false,
		Region: "us-east-1", BucketLookup: minio.BucketLookupPath,
	})
	if err != nil {
		t.Fatalf("create loopback S3 SDK client: %v", err)
	}
	bucket := fmt.Sprintf("goauthy-async-%d", time.Now().UnixNano())
	if err := client.MakeBucket(ctx, bucket, minio.MakeBucketOptions{Region: "us-east-1"}); err != nil {
		t.Fatalf("create disposable S3 bucket: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		for object := range client.ListObjects(cleanupCtx, bucket, minio.ListObjectsOptions{Recursive: true}) {
			if object.Err != nil {
				t.Errorf("list disposable S3 objects: %v", object.Err)
				return
			}
			if err := client.RemoveObject(cleanupCtx, bucket, object.Key, minio.RemoveObjectOptions{}); err != nil {
				t.Errorf("remove disposable S3 object %q: %v", object.Key, err)
				return
			}
		}
		if err := client.RemoveBucket(cleanupCtx, bucket); err != nil {
			t.Errorf("remove disposable S3 bucket: %v", err)
		}
	})

	gate := &s3PutGate{}
	forward := httputil.NewSingleHostReverseProxy(endpoint)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Gate the LocalArchive tail publication, never an unrelated control
		// write or owner-lease heartbeat.
		if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/local/v1/tail/") && gate.holdOnce(r.Context()) {
			return
		}
		if delay := gate.delay(); delay > 0 && r.Method == http.MethodPut {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(delay):
			}
		}
		forward.ServeHTTP(w, r)
	}))
	t.Cleanup(proxy.Close)
	proxyURL, err := loopbackObjectEndpoint(proxy.URL)
	if err != nil {
		t.Fatalf("validate loopback S3 proxy: %v", err)
	}

	for _, durability := range []rhiza.ObjectStoreDurability{rhiza.ObjectStoreDurabilityBeforeAck, rhiza.ObjectStoreDurabilityAsync} {
		t.Run(string(durability), func(t *testing.T) {
			config := rhiza.Config{
				Local: true, ClusterID: "async-durability-" + string(durability) + "-" + fmt.Sprint(time.Now().UnixNano()), NodeID: "local",
				DataDir: t.TempDir(), ObjStoreProvider: "s3", ObjStoreEndpoint: proxyURL.Host, ObjStoreBucket: bucket,
				ObjStorePrefix: string(durability), ObjStoreRegion: "us-east-1", ObjStoreInsecure: true,
				ObjStoreAccessKey: "test", ObjStoreSecretKey: "test", ObjStoreDurability: durability,
				ObjStoreSyncInterval: time.Hour, ObjStoreGCInterval: time.Hour, CheckpointInterval: time.Hour,
			}
			db, err := rhiza.Open(ctx, config)
			if err != nil {
				t.Fatalf("open Local %s database: %v", durability, err)
			}
			defer func() {
				gate.release()
				if db != nil {
					_ = db.Close()
				}
			}()
			if err := waitForLocalReady(ctx, db); err != nil {
				t.Fatalf("wait for Local %s readiness: %v", durability, err)
			}
			if _, err := db.Execute(ctx, rhiza.ExecuteRequest{RequestID: "schema-" + string(durability), SQL: `CREATE TABLE durability_rows (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)`}); err != nil {
				t.Fatalf("create Local %s schema: %v", durability, err)
			}

			gate.arm()
			result := make(chan error, 1)
			go func() {
				_, err := db.Execute(ctx, rhiza.ExecuteRequest{RequestID: "gated-" + string(durability), SQL: `INSERT INTO durability_rows VALUES (1, 'same payload')`})
				result <- err
			}()
			if durability == rhiza.ObjectStoreDurabilityBeforeAck {
				gate.wait(t, ctx)
				select {
				case err := <-result:
					t.Fatalf("before-ack Execute returned while its remote PUT was gated: %v", err)
				case <-time.After(150 * time.Millisecond):
				}
				gate.release()
				if err := <-result; err != nil {
					t.Fatalf("before-ack Execute after release: %v", err)
				}
			} else {
				select {
				case err := <-result:
					if err != nil {
						t.Fatalf("async Execute while gate armed: %v", err)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("async Execute waited for remote PUT")
				}
				if gate.entered() != 0 {
					t.Fatalf("async Execute published while the hourly sync was idle: gated PUTs=%d", gate.entered())
				}
				gate.release()
			}

			gate.setDelay(100 * time.Millisecond)
			samples := make([]time.Duration, 0, 3)
			for id := 2; id <= 4; id++ {
				started := time.Now()
				if _, err := db.Execute(ctx, rhiza.ExecuteRequest{RequestID: fmt.Sprintf("sample-%s-%d", durability, id), SQL: `INSERT INTO durability_rows VALUES (?, 'same payload')`, Args: []any{int64(id)}}); err != nil {
					t.Fatalf("timing Execute %d: %v", id, err)
				}
				samples = append(samples, time.Since(started))
			}
			sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
			total := samples[0] + samples[1] + samples[2]
			t.Logf("durability_timing mode=%s remote_put_delay=%s samples=%v median=%s total=%s", durability, 100*time.Millisecond, samples, samples[1], total)

			if durability == rhiza.ObjectStoreDurabilityAsync {
				gate.arm()
				closeResult := make(chan error, 1)
				go func() { closeResult <- db.Close() }()
				gate.wait(t, ctx)
				gate.release()
				if err := <-closeResult; err != nil {
					t.Fatalf("graceful async Close flush: %v", err)
				}
				db = nil
			} else if err := db.Close(); err != nil {
				t.Fatalf("graceful before-ack Close: %v", err)
			} else {
				db = nil
			}

			restoreConfig := config
			restoreConfig.DataDir = t.TempDir()
			restored, err := rhiza.Open(ctx, restoreConfig)
			if err != nil {
				t.Fatalf("restore %s on fresh DataDir: %v", durability, err)
			}
			defer restored.Close()
			rows, err := restored.Query(ctx, rhiza.QueryRequest{SQL: `SELECT id, payload FROM durability_rows ORDER BY id`, Consistency: rhiza.ConsistencyLinearizable})
			if err != nil || len(rows.Rows) != 4 {
				t.Fatalf("restored %s rows=%v err=%v, want four rows", durability, rows.Rows, err)
			}
		})
	}
}

type s3PutGate struct {
	mu       sync.Mutex
	releaseC chan struct{}
	enteredC chan struct{}
	delayFor time.Duration
	puts     int
}

func (g *s3PutGate) arm() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.releaseC = make(chan struct{})
	g.enteredC = make(chan struct{}, 1)
	g.puts = 0
}

func (g *s3PutGate) holdOnce(ctx context.Context) bool {
	g.mu.Lock()
	if g.releaseC == nil || g.puts != 0 {
		g.mu.Unlock()
		return false
	}
	g.puts++
	releaseC, enteredC := g.releaseC, g.enteredC
	g.mu.Unlock()
	enteredC <- struct{}{}
	select {
	case <-releaseC:
		return false
	case <-ctx.Done():
		return true
	}
}

func (g *s3PutGate) wait(t *testing.T, ctx context.Context) {
	t.Helper()
	g.mu.Lock()
	enteredC := g.enteredC
	g.mu.Unlock()
	select {
	case <-enteredC:
	case <-ctx.Done():
		t.Fatalf("gated S3 PUT did not arrive: %v", ctx.Err())
	}
}

func (g *s3PutGate) release() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.releaseC != nil {
		close(g.releaseC)
		g.releaseC = nil
	}
}

func (g *s3PutGate) entered() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.puts
}

func (g *s3PutGate) setDelay(delay time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.delayFor = delay
}

func (g *s3PutGate) delay() time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.delayFor
}
