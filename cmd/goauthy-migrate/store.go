package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/oidc"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

func migrationConfig() (rhiza.Config, error) {
	var c rhiza.Config
	if os.Getenv("GOAUTHY_RHIZA_PROFILE") != storage.RhizaProfileStandaloneLocal || os.Getenv("GOAUTHY_MANAGED_HA") != "" || os.Getenv("RHIZA_GENERATION_GUARD") != "" {
		return c, errors.New("offline standalone-local profile required")
	}
	if os.Getenv("GOAUTHY_RHIZA_OBJECT_STORE_PROVIDER") == "filesystem" {
		// The filesystem adapter is for isolated offline archives only.
		if os.Getenv("GOAUTHY_RHIZA_OBJECT_STORE_BUCKET") != "" || os.Getenv("GOAUTHY_RHIZA_OBJECT_STORE_ENDPOINT") != "" {
			return c, errors.New("ambiguous filesystem profile")
		}
		c = rhiza.Config{Local: true, DataDir: os.Getenv("GOAUTHY_DATA_DIR"), ClusterID: os.Getenv("GOAUTHY_CLUSTER_ID"), NodeID: os.Getenv("GOAUTHY_NODE_ID"), ObjStoreProvider: rhiza.ObjectStoreProviderFilesystem, ObjStoreDir: os.Getenv("GOAUTHY_RHIZA_OBJECT_STORE_DIR"), ObjStorePrefix: os.Getenv("GOAUTHY_RHIZA_OBJECT_STORE_PREFIX"), ObjStoreDurability: rhiza.ObjectStoreDurabilityBeforeAck}
		if !filepath.IsAbs(c.ObjStoreDir) || filepath.Clean(c.ObjStoreDir) == "/" {
			return c, errors.New("absolute dedicated object directory required")
		}
	} else {
		var err error
		c, err = storage.RhizaConfigFromEnv(os.Getenv)
		if err != nil {
			return c, errors.New("invalid Local environment")
		}
	}
	if !filepath.IsAbs(c.DataDir) || filepath.Clean(c.DataDir) == "/" || c.NodeID == "" || c.ClusterID == "" || strings.ContainsAny(string(c.ClusterID), "/\\") || !filepath.IsLocal(string(c.ClusterID)) || c.ClusterID == "." || c.ObjStorePrefix == "" || c.ObjStorePrefix == "." || !filepath.IsLocal(c.ObjStorePrefix) || path.Clean(c.ObjStorePrefix) != c.ObjStorePrefix {
		return c, errors.New("dedicated absolute data directory, cluster ID, node ID and clean object prefix required")
	}
	c.ObjStoreDurability = rhiza.ObjectStoreDurabilityBeforeAck
	c.ObjStoreSyncInterval = 0
	return c, nil
}

func prepareStore(ctx context.Context, c rhiza.Config, fresh bool) error {
	if fresh {
		if _, err := os.Lstat(c.DataDir); !errors.Is(err, os.ErrNotExist) {
			return errors.New("import requires an unused data directory")
		}
	} else {
		info, err := os.Lstat(c.DataDir)
		if err != nil || !info.IsDir() {
			return errors.New("expected existing offline data directory")
		}
		marker, err := os.Lstat(filepath.Join(c.DataDir, "local-backup.json"))
		if err != nil || !marker.Mode().IsRegular() {
			return errors.New("missing Local binding, recover with matching init binary first")
		}
	}
	var populated bool
	if c.ObjStoreProvider == rhiza.ObjectStoreProviderFilesystem {
		if fresh {
			if err := os.Mkdir(c.ObjStoreDir, 0700); err != nil {
				return errors.New("import requires a new archive directory")
			}
		} else {
			entries, err := os.ReadDir(filepath.Join(c.ObjStoreDir, c.ObjStorePrefix, string(c.ClusterID), "local", "v1"))
			populated = err == nil && len(entries) > 0
		}
	} else {
		bucket, err := storage.OpenObjectStore(ctx, c)
		if err != nil {
			return errors.New("cannot inspect archive bucket")
		}
		prefix := c.ObjStorePrefix
		if !fresh {
			prefix = path.Join(prefix, string(c.ClusterID), "local/v1")
		}
		err = bucket.Iter(ctx, prefix+"/", func(string) error { populated = true; return nil })
		if closeErr := bucket.Close(); err != nil || closeErr != nil {
			return errors.New("archive listing failed")
		}
	}
	if fresh == populated {
		return errors.New("expected an empty import prefix or populated source archive")
	}
	if fresh {
		if err := os.Mkdir(c.DataDir, 0700); err != nil {
			return errors.New("cannot reserve new data directory")
		}
	}
	return nil
}

func withStore(ctx context.Context, c rhiza.Config, fresh bool, fn func(*rhiza.DB) error) (err error) {
	if err = prepareStore(ctx, c, fresh); err != nil {
		return err
	}
	db, err := rhiza.Open(ctx, c)
	if err != nil {
		return errors.New("cannot open offline Local store, check SDK, binding and ownership")
	}
	defer func() {
		if db.Close() != nil {
			err = errors.New("Local store close failed")
		}
	}()
	timeout := time.NewTimer(2 * time.Minute)
	defer timeout.Stop()
	for !db.Ready() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout.C:
			return errors.New("Local store readiness timeout")
		case <-time.After(20 * time.Millisecond):
		}
	}
	if fresh {
		if err = storage.Migrate(ctx, db); err != nil {
			return errors.New("target schema creation failed")
		}
	}
	if err = storage.Ready(ctx, db); err != nil {
		return fmt.Errorf("expected healthy schema %d", storage.SchemaVersion())
	}
	if !fresh {
		result, err := db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT kid FROM oidc_signing_keys LIMIT 1", Consistency: rhiza.ConsistencyLinearizable})
		if err != nil {
			return errors.New("cannot inspect signing keys")
		}
		if len(result.Rows) > 0 {
			ring, err := oidc.LoadKeyring(os.Getenv("GOAUTHY_MASTER_KEY_DIR"), os.Getenv("GOAUTHY_ACTIVE_MASTER_KEY_ID"))
			if err != nil {
				return errors.New("cannot load master keys")
			}
			if _, err := oidc.LoadActiveSigningKey(ctx, db, ring, os.Getenv("GOAUTHY_ISSUER")); err != nil {
				return errors.New("cannot decrypt active signing key")
			}
		}
	}
	if err = fn(db); err != nil {
		return errors.New("logical record processing failed")
	}
	return nil
}
