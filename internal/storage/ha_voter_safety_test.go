package storage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/mrchypark/rhiza"
)

func haFixtureIdentity() error {
	token := os.Getenv("GOAUTHY_HA_FIXTURE_TOKEN")
	if len(token) != 64 {
		return errors.New("missing fixture token")
	}
	marker, err := os.ReadFile("/tmp/goauthy-ha-fixture-owner")
	if err != nil || string(marker) != token {
		return errors.New("fixture owner marker mismatch")
	}
	cmd, err := os.ReadFile("/proc/1/cmdline")
	if err != nil || !(strings.Contains(string(cmd), "/usr/local/bin/docker-entrypoint.sh\x00/app/application\x00") || strings.HasPrefix(string(cmd), "/app/application\x00")) {
		return fmt.Errorf("fixture process identity mismatch: %q: %v", cmd, err)
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Name != "lo" {
		return errors.New("fixture network is not loopback-only")
	}
	return nil
}

func haTree(t *testing.T, root string) map[string][32]byte {
	t.Helper()
	files := map[string][32]byte{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("unexpected non-regular file: %s", path)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel == filepath.Join("qlog", "lock.qlog") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files[rel] = sha256.Sum256(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("empty voter data tree")
	}
	return files
}

// TestHAVoterSafety uses only temporary local voter directories and loopback peers.
func TestHAVoterSafety(t *testing.T) {
	if os.Getenv("GOAUTHY_HA_ISOLATED_TEST") != "1" {
		t.Skip("run scripts/test-ha-voter-safety.sh")
	}
	if err := haFixtureIdentity(); err != nil {
		t.Fatal(err)
	}
	const cluster = "goauthy-ha-voter-safety"
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	bucket := "goauthy-ha-" + hex.EncodeToString(random)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	client, err := minio.New("127.0.0.1:4566", &minio.Options{Creds: credentials.NewStaticV4("test", "test", ""), Secure: false, Region: "us-east-1", BucketLookup: minio.BucketLookupPath})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.MakeBucket(ctx, bucket, minio.MakeBucketOptions{Region: "us-east-1"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for obj := range client.ListObjects(cleanupCtx, bucket, minio.ListObjectsOptions{Recursive: true}) {
			if obj.Err != nil {
				t.Errorf("list owned bucket: %v", obj.Err)
				return
			}
			if err := client.RemoveObject(cleanupCtx, bucket, obj.Key, minio.RemoveObjectOptions{}); err != nil {
				t.Errorf("remove owned object: %v", err)
				return
			}
		}
		if err := client.RemoveBucket(cleanupCtx, bucket); err != nil {
			t.Errorf("remove owned bucket: %v", err)
			return
		}
		exists, err := client.BucketExists(cleanupCtx, bucket)
		if err != nil || exists {
			t.Errorf("owned bucket cleanup: exists=%v err=%v", exists, err)
		}
	})
	root := t.TempDir()
	members := make([]rhiza.Member, 3)
	listeners := make([]net.PacketConn, 3)
	for i := range members {
		l, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners[i] = l
		id, token := fmt.Sprintf("voter-%d", i), fmt.Sprintf("peer-token-%d", i)
		members[i] = rhiza.Member{ID: rhiza.NodeID(id), PeerURL: "quic://" + l.LocalAddr().String(), PublicKey: rhiza.PeerPublicKey(cluster, id, token)}
	}
	for _, l := range listeners {
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	configs := make([]rhiza.Config, 3)
	for i := range configs {
		configs[i] = rhiza.Config{ClusterID: cluster, NodeID: string(members[i].ID), DataDir: filepath.Join(root, string(members[i].ID)), PeerAddr: members[i].PeerURL[len("quic://"):], PeerToken: fmt.Sprintf("peer-token-%d", i), AdminToken: "admin-token", Members: members, ObjStoreProvider: "s3", ObjStoreEndpoint: "127.0.0.1:4566", ObjStoreBucket: bucket, ObjStorePrefix: "test", ObjStoreAccessKey: "test", ObjStoreSecretKey: "test", ObjStoreRegion: "us-east-1", ObjStoreInsecure: true, ObjStoreDurability: rhiza.ObjectStoreDurabilityBeforeAck}
	}
	nodes := make([]*rhiza.DB, 3)
	t.Cleanup(func() {
		for i, db := range nodes {
			if db != nil {
				if err := db.Close(); err != nil {
					t.Errorf("close voter %d: %v", i, err)
				}
			}
		}
	})
	var wg sync.WaitGroup
	errs := make([]error, 3)
	for i := range nodes {
		wg.Add(1)
		go func(i int) { defer wg.Done(); nodes[i], errs[i] = rhiza.Open(ctx, configs[i]) }(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("open voter %d: %v", i, err)
		}
	}
	for i, db := range nodes {
		for !db.Ready() {
			select {
			case <-ctx.Done():
				t.Fatalf("voter %d not ready: %v", i, ctx.Err())
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	if _, err := Execute(ctx, nodes[0], rhiza.ExecuteRequest{RequestID: "ha-create", SQL: "CREATE TABLE ha_safety (id INTEGER PRIMARY KEY)"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(ctx, nodes[0], rhiza.ExecuteRequest{RequestID: "ha-before", SQL: "INSERT INTO ha_safety VALUES (1)"}); err != nil {
		t.Fatal(err)
	}
	if err := nodes[1].Close(); err != nil {
		t.Fatal(err)
	}
	nodes[1] = nil
	walBefore := haTree(t, configs[1].DataDir)
	identity, ok := walBefore[filepath.Join("qlog", "voter-identity.json")]
	if !ok || identity == sha256.Sum256(nil) {
		t.Fatal("original voter identity missing or empty")
	}
	segments := 0
	for name, digest := range walBefore {
		if strings.HasPrefix(name, "qlog/seg_") && strings.HasSuffix(name, ".log") && digest != sha256.Sum256(nil) {
			segments++
		}
	}
	if segments == 0 {
		t.Fatal("original voter WAL segments missing or empty")
	}
	t.Logf("original voter identity and %d WAL segment(s) hashed", segments)
	if _, err := Execute(ctx, nodes[0], rhiza.ExecuteRequest{RequestID: "ha-two-voters", SQL: "INSERT INTO ha_safety VALUES (4)"}); err != nil {
		t.Fatalf("two-voter write: %v", err)
	}
	lost := configs[1]
	lost.DataDir = filepath.Join(root, "empty-replacement")
	replacement, err := rhiza.Open(ctx, lost)
	if replacement != nil {
		replacement.Close()
	}
	if !errors.Is(err, rhiza.ErrVoterStateLost) {
		t.Fatalf("empty voter: expected ErrVoterStateLost, got %v", err)
	}
	if after := haTree(t, configs[1].DataDir); !reflect.DeepEqual(walBefore, after) {
		t.Fatalf("original voter identity/WAL changed during empty replacement: before=%v after=%v", walBefore, after)
	}
	nodes[1], err = rhiza.Open(ctx, configs[1])
	if err != nil {
		t.Fatalf("reopen original voter WAL: %v", err)
	}
	for !nodes[1].Ready() {
		select {
		case <-ctx.Done():
			t.Fatalf("original voter not ready: %v", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	before, err := nodes[1].Query(ctx, rhiza.QueryRequest{SQL: "SELECT id FROM ha_safety WHERE id = 1"})
	if err != nil || len(before.Rows) != 1 {
		t.Fatalf("original voter data: rows=%v err=%v", before.Rows, err)
	}
	if err := nodes[1].Close(); err != nil {
		t.Fatal(err)
	}
	nodes[1] = nil
	if err := nodes[2].Close(); err != nil {
		t.Fatal(err)
	}
	nodes[2] = nil
	attempt, stop := context.WithTimeout(ctx, 5*time.Second)
	unknownRequest := rhiza.ExecuteRequest{RequestID: "ha-no-quorum", SQL: "INSERT INTO ha_safety VALUES (2)"}
	_, err = Execute(attempt, nodes[0], unknownRequest)
	stop()
	if err == nil {
		t.Fatal("write succeeded without quorum")
	}
	if !errors.Is(err, rhiza.ErrCommitUnknown) {
		t.Fatalf("no-quorum did not exercise commit-unknown recovery: %v", err)
	}
	t.Logf("no-quorum write rejected: %v", err)
	for _, i := range []int{1, 2} {
		nodes[i], err = rhiza.Open(ctx, configs[i])
		if err != nil {
			t.Fatalf("recover voter %d: %v", i, err)
		}
	}
	for i, db := range nodes {
		for !db.Ready() {
			select {
			case <-ctx.Done():
				t.Fatalf("recovered voter %d not ready: %v", i, ctx.Err())
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	resolution, err := nodes[0].ResolveExecute(ctx, unknownRequest)
	if err != nil {
		t.Fatalf("observe original request after quorum recovery: %v", err)
	}
	t.Logf("original request resolution after quorum recovery: state=%s receipt=%+v durability=%+v", resolution.State, resolution.Receipt, resolution.Durability)
	status, err := nodes[0].RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: unknownRequest.RequestID})
	if err != nil {
		t.Fatalf("status of original request: %v", err)
	}
	t.Logf("original request status after quorum recovery: %+v", status)
	rows, err := nodes[1].Query(ctx, rhiza.QueryRequest{SQL: "SELECT id FROM ha_safety WHERE id = 2"})
	if err != nil || len(rows.Rows) > 1 {
		t.Fatalf("original request data observation: rows=%v err=%v", rows.Rows, err)
	}
	switch resolution.State {
	case rhiza.ResolveExecuteUnknownOrExpired:
		if resolution.Receipt != nil || status.State != rhiza.RequestStateUnknownOrExpired || status.Receipt != nil {
			t.Fatalf("inconsistent unknown request: resolution=%+v status=%+v", resolution, status)
		}
	case rhiza.ResolveExecuteRetained:
		if resolution.Receipt == nil || status.Receipt == nil || resolution.Receipt.Status != status.Receipt.Status {
			t.Fatalf("inconsistent retained request: resolution=%+v status=%+v", resolution, status)
		}
		switch resolution.Receipt.Status {
		case rhiza.MutationCommitted:
			if status.State != rhiza.RequestStateCommitted || len(rows.Rows) != 1 {
				t.Fatalf("committed request inconsistent: status=%+v rows=%v", status, rows.Rows)
			}
		case rhiza.MutationRejected:
			if status.State != rhiza.RequestStateRejected || len(rows.Rows) != 0 {
				t.Fatalf("rejected request inconsistent: status=%+v rows=%v", status, rows.Rows)
			}
		default:
			t.Fatalf("unexpected receipt: %+v", resolution.Receipt)
		}
	default:
		t.Fatalf("unexpected request resolution: %+v", resolution)
	}
	t.Logf("original request row count after recovery: %d", len(rows.Rows))
	if _, err := Execute(ctx, nodes[1], rhiza.ExecuteRequest{RequestID: "ha-after", SQL: "INSERT INTO ha_safety VALUES (3)"}); err != nil {
		t.Fatalf("write after quorum recovery: %v", err)
	}
	result, err := nodes[1].Query(ctx, rhiza.QueryRequest{SQL: "SELECT id FROM ha_safety WHERE id IN (1, 3, 4) ORDER BY id"})
	if err != nil || len(result.Rows) != 3 {
		t.Fatalf("acknowledged data after recovery: rows=%v err=%v", result.Rows, err)
	}
}
