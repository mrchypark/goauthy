//go:build !rhiza_legacy_compat

package storage

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/rhiza"
)

func TestRhizaConfigFromEnvWALTuningAndOpen(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "data")
	env := map[string]string{
		"GOAUTHY_RHIZA_PROFILE":                 RhizaProfileStandalone,
		"GOAUTHY_CLUSTER_ID":                    "cluster-1",
		"GOAUTHY_NODE_ID":                       "node-1",
		"GOAUTHY_DATA_DIR":                      dir,
		"GOAUTHY_RHIZA_WAL_SYNC_INTERVAL":       "10ms",
		"GOAUTHY_RHIZA_WAL_GROUP_COMMIT_DELAY":  "10ms",
		"GOAUTHY_RHIZA_WAL_ASYNC_PERIODIC_SYNC": "true",
	}
	cfg, err := RhizaConfigFromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("RhizaConfigFromEnv: %v", err)
	}
	if cfg.WALSyncInterval != 10*time.Millisecond || cfg.WALGroupCommitDelay != 10*time.Millisecond || !cfg.WALAsyncPeriodicSync {
		t.Fatalf("unexpected WAL tuning config: %+v", cfg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	db, err := rhiza.Open(ctx, cfg)
	if err != nil {
		t.Fatalf("rhiza.Open rejected tuned config: %v", err)
	}
	_ = db.Close()
}

func TestRhizaConfigFromEnvWALTuningBounds(t *testing.T) {
	t.Parallel()
	cases := []struct {
		key, val string
		wantErr  bool
	}{
		{"GOAUTHY_RHIZA_WAL_SYNC_INTERVAL", "9ms", true},
		{"GOAUTHY_RHIZA_WAL_SYNC_INTERVAL", "10ms", false},
		{"GOAUTHY_RHIZA_WAL_SYNC_INTERVAL", "1m", false},
		{"GOAUTHY_RHIZA_WAL_SYNC_INTERVAL", "1m1ms", true},
		{"GOAUTHY_RHIZA_WAL_GROUP_COMMIT_DELAY", "-1ms", true},
		{"GOAUTHY_RHIZA_WAL_GROUP_COMMIT_DELAY", "0s", false},
		{"GOAUTHY_RHIZA_WAL_GROUP_COMMIT_DELAY", "10ms", false},
		{"GOAUTHY_RHIZA_WAL_GROUP_COMMIT_DELAY", "11ms", true},
		{"GOAUTHY_RHIZA_WAL_ASYNC_PERIODIC_SYNC", "maybe", true},
		{"GOAUTHY_RHIZA_WAL_ASYNC_PERIODIC_SYNC", "false", false},
	}
	for _, tc := range cases {
		env := map[string]string{
			"GOAUTHY_RHIZA_PROFILE": RhizaProfileDev,
			"GOAUTHY_CLUSTER_ID":    "cluster-1",
			"GOAUTHY_NODE_ID":       "node-1",
			"GOAUTHY_DATA_DIR":      "/tmp/goauthy-wal-bounds",
			tc.key:                  tc.val,
		}
		_, err := RhizaConfigFromEnv(func(k string) string { return env[k] })
		if tc.wantErr && (err == nil || !strings.Contains(err.Error(), tc.key)) {
			t.Fatalf("%s=%q: err=%v, want error mentioning %s", tc.key, tc.val, err, tc.key)
		}
		if !tc.wantErr && err != nil {
			t.Fatalf("%s=%q: unexpected err=%v", tc.key, tc.val, err)
		}
	}
}

func TestRhizaConfigFromEnvBeforeAckRejectsAsyncWALTuning(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"GOAUTHY_RHIZA_WAL_GROUP_COMMIT_DELAY", "GOAUTHY_RHIZA_WAL_ASYNC_PERIODIC_SYNC"} {
		val := "5ms"
		if key == "GOAUTHY_RHIZA_WAL_ASYNC_PERIODIC_SYNC" {
			val = "true"
		}
		// Durable standalone (S3 before-ack) and GCS before-ack must fail closed.
		for _, provider := range []string{"s3", "gcs"} {
			env := map[string]string{
				"GOAUTHY_RHIZA_PROFILE":               RhizaProfileStandalone,
				"GOAUTHY_CLUSTER_ID":                  "cluster-1",
				"GOAUTHY_NODE_ID":                     "node-1",
				"GOAUTHY_DATA_DIR":                    "/tmp/goauthy-before-ack",
				"GOAUTHY_RHIZA_OBJECT_STORE_PROVIDER": provider,
				"GOAUTHY_RHIZA_OBJECT_STORE_BUCKET":   "bucket",
				"GOAUTHY_RHIZA_OBJECT_STORE_PREFIX":   "prefix",
				key:                                   val,
			}
			if _, err := RhizaConfigFromEnv(func(k string) string { return env[k] }); err == nil {
				t.Fatalf("before-ack (%s) unexpectedly accepted %s=%s", provider, key, val)
			}
		}
		// standalone-local with explicit async S3 accepts WAL group-commit/periodic-sync tuning.
		asyncEnv := map[string]string{
			"GOAUTHY_RHIZA_PROFILE":                 RhizaProfileStandaloneLocal,
			"GOAUTHY_CLUSTER_ID":                    "cluster-1",
			"GOAUTHY_NODE_ID":                       "node-1",
			"GOAUTHY_DATA_DIR":                      "/tmp/goauthy-local-async",
			"GOAUTHY_RHIZA_OBJECT_STORE_BUCKET":     "bucket",
			"GOAUTHY_RHIZA_OBJECT_STORE_PREFIX":     "prefix",
			"GOAUTHY_RHIZA_OBJECT_STORE_DURABILITY": "async",
			key:                                     val,
		}
		if _, err := RhizaConfigFromEnv(func(k string) string { return asyncEnv[k] }); err != nil {
			t.Fatalf("standalone-local async unexpectedly rejected %s=%s: %v", key, val, err)
		}
	}
}
