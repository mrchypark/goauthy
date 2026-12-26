package storage

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mrchypark/rhiza"
)

const (
	// RhizaProfileStandalone is the production single-node profile.
	RhizaProfileStandalone = "standalone"
	// RhizaProfileStandaloneLocal opts into Rhiza's Local archive protocol.
	RhizaProfileStandaloneLocal = "standalone-local"
	// RhizaProfileDev is one local embedded node. It never accepts cluster
	// peers or object-store credentials.
	RhizaProfileDev = "dev"
	// RhizaProfileCluster is exactly three fixed embedded peers.
	RhizaProfileCluster = "cluster"
)

var rhizaClusterEnv = []string{
	"GOAUTHY_RHIZA_PEER_ADDR",
	"GOAUTHY_RHIZA_ADMIN_TOKEN",
	"GOAUTHY_RHIZA_PEER_TOKEN",
	"GOAUTHY_RHIZA_MEMBERS",
	"GOAUTHY_RHIZA_OBJECT_STORE_PROVIDER",
	"GOAUTHY_RHIZA_OBJECT_STORE_DIR",
	"GOAUTHY_RHIZA_OBJECT_STORE_ENDPOINT",
	"GOAUTHY_RHIZA_OBJECT_STORE_BUCKET",
	"GOAUTHY_RHIZA_OBJECT_STORE_PREFIX",
	"GOAUTHY_RHIZA_OBJECT_STORE_REGION",
	"GOAUTHY_RHIZA_OBJECT_STORE_INSECURE",
	"GOAUTHY_RHIZA_OBJECT_STORE_RETRIES",
	"GOAUTHY_RHIZA_OBJECT_STORE_ACCESS_KEY",
	"GOAUTHY_RHIZA_OBJECT_STORE_SECRET_KEY",
	"GOAUTHY_RHIZA_OBJECT_STORE_SESSION_TOKEN",
	"GOAUTHY_RHIZA_OBJECT_STORE_SERVICE_ACCOUNT",
	"GOAUTHY_RHIZA_OBJECT_STORE_AZURE_TENANT_ID",
	"GOAUTHY_RHIZA_OBJECT_STORE_AZURE_CLIENT_ID",
	"GOAUTHY_RHIZA_OBJECT_STORE_AZURE_CLIENT_SECRET",
	"GOAUTHY_RHIZA_OBJECT_STORE_AZURE_STORAGE_ACCOUNT",
	"GOAUTHY_RHIZA_OBJECT_STORE_AZURE_STORAGE_ACCOUNT_KEY",
	"GOAUTHY_RHIZA_OBJECT_STORE_AZURE_CONNECTION_STRING",
	"GOAUTHY_RHIZA_OBJECT_STORE_AZURE_USER_ASSIGNED_ID",
	"GOAUTHY_RHIZA_OBJECT_STORE_DURABILITY",
	"GOAUTHY_RHIZA_OBJECT_STORE_SYNC_INTERVAL",
	"GOAUTHY_RHIZA_OBJECT_STORE_BATCH_DELAY",
	"GOAUTHY_RHIZA_OBJECT_STORE_ARCHIVE_COMPRESSION",
	"GOAUTHY_RHIZA_OBJECT_STORE_ARCHIVE_INLINE",
	"GOAUTHY_RHIZA_OBJECT_STORE_GC_INTERVAL",
	"GOAUTHY_RHIZA_OBJECT_STORE_GC_GRACE_PERIOD",
	"GOAUTHY_RHIZA_CHECKPOINT_INTERVAL",
}

const (
	rhizaCheckpointIntervalEnv         = "GOAUTHY_RHIZA_CHECKPOINT_INTERVAL"
	rhizaObjectStoreDurabilityEnv      = "GOAUTHY_RHIZA_OBJECT_STORE_DURABILITY"
	rhizaObjectStoreSyncIntervalEnv    = "GOAUTHY_RHIZA_OBJECT_STORE_SYNC_INTERVAL"
	rhizaObjectStoreBatchDelayEnv      = "GOAUTHY_RHIZA_OBJECT_STORE_BATCH_DELAY"
	rhizaObjectStoreArchiveCompEnv     = "GOAUTHY_RHIZA_OBJECT_STORE_ARCHIVE_COMPRESSION"
	rhizaObjectStoreArchiveInlineEnv   = "GOAUTHY_RHIZA_OBJECT_STORE_ARCHIVE_INLINE"
	rhizaWALSyncIntervalEnv            = "GOAUTHY_RHIZA_WAL_SYNC_INTERVAL"
	rhizaWALGroupCommitDelayEnv        = "GOAUTHY_RHIZA_WAL_GROUP_COMMIT_DELAY"
	rhizaWALAsyncPeriodicSyncEnv       = "GOAUTHY_RHIZA_WAL_ASYNC_PERIODIC_SYNC"
	// One second matches the deterministic HA backup E2E polling cadence;
	// 24 hours prevents an accidental interval from disabling useful checkpoints.
	rhizaCheckpointIntervalMin = time.Second
	rhizaCheckpointIntervalMax = 24 * time.Hour
	// Async Local archival is an explicit S3-only opt-in. A one-second default
	// limits normal operation lag without presenting an outage as an RPO bound.
	rhizaAsyncSyncIntervalDefault = time.Second
	rhizaAsyncSyncIntervalMin     = time.Second
	rhizaAsyncSyncIntervalMax     = 24 * time.Hour
	// Zero disables barrier batching. One second is Rhiza's own upper bound.
	rhizaBatchDelayMax = time.Second
)

var unsupportedClusterObjectStoreEnv = []string{
	"GOAUTHY_RHIZA_OBJECT_STORE_DIR",
	"GOAUTHY_RHIZA_OBJECT_STORE_RETRIES",
	"GOAUTHY_RHIZA_OBJECT_STORE_SERVICE_ACCOUNT",
	"GOAUTHY_RHIZA_OBJECT_STORE_AZURE_TENANT_ID",
	"GOAUTHY_RHIZA_OBJECT_STORE_AZURE_CLIENT_ID",
	"GOAUTHY_RHIZA_OBJECT_STORE_AZURE_CLIENT_SECRET",
	"GOAUTHY_RHIZA_OBJECT_STORE_AZURE_STORAGE_ACCOUNT",
	"GOAUTHY_RHIZA_OBJECT_STORE_AZURE_STORAGE_ACCOUNT_KEY",
	"GOAUTHY_RHIZA_OBJECT_STORE_AZURE_CONNECTION_STRING",
	"GOAUTHY_RHIZA_OBJECT_STORE_AZURE_USER_ASSIGNED_ID",
	"GOAUTHY_RHIZA_OBJECT_STORE_DURABILITY",
	"GOAUTHY_RHIZA_OBJECT_STORE_SYNC_INTERVAL",
	"GOAUTHY_RHIZA_OBJECT_STORE_GC_INTERVAL",
	"GOAUTHY_RHIZA_OBJECT_STORE_GC_GRACE_PERIOD",
}

// s3OnlyObjectStoreEnv cannot be set for GCS. Rhiza uses Application Default
// Credentials for GCS; accepting any S3 setting here would make a deployment
// look configured while silently ignoring its credential or transport intent.
var s3OnlyObjectStoreEnv = []string{
	"GOAUTHY_RHIZA_OBJECT_STORE_ENDPOINT",
	"GOAUTHY_RHIZA_OBJECT_STORE_REGION",
	"GOAUTHY_RHIZA_OBJECT_STORE_INSECURE",
	"GOAUTHY_RHIZA_OBJECT_STORE_ACCESS_KEY",
	"GOAUTHY_RHIZA_OBJECT_STORE_SECRET_KEY",
	"GOAUTHY_RHIZA_OBJECT_STORE_SESSION_TOKEN",
}

// RhizaConfigFromEnv builds only the supported embedded Rhiza profiles.
// It intentionally does not configure Rhiza's optional HTTP handler: GoAuthy
// calls the public in-process API and owns the only public HTTP listener.
//
// Required in all profiles: GOAUTHY_RHIZA_PROFILE, GOAUTHY_CLUSTER_ID,
// GOAUTHY_NODE_ID, and GOAUTHY_DATA_DIR. Standalone may opt into durable
// object storage with a bucket and prefix; partial settings fail closed.
// Dev remains local-only. The cluster profile additionally
// requires GOAUTHY_RHIZA_PEER_ADDR, GOAUTHY_RHIZA_MEMBERS (a three-element
// JSON array with distinct voter tokens, from which public member keys and
// this process's peer token are derived), and
// GOAUTHY_RHIZA_ADMIN_TOKEN (GOAUTHY_RHIZA_PEER_TOKEN is the legacy alias),
// GOAUTHY_RHIZA_OBJECT_STORE_BUCKET, and GOAUTHY_RHIZA_OBJECT_STORE_PREFIX.
// S3 is the default object-store provider. GCS uses Application Default
// Credentials only; service-account JSON and S3 settings are rejected.
func RhizaConfigFromEnv(getenv func(string) string) (rhiza.Config, error) {
	profile := getenv("GOAUTHY_RHIZA_PROFILE")
	clusterID := getenv("GOAUTHY_CLUSTER_ID")
	nodeID := getenv("GOAUTHY_NODE_ID")
	dataDir := getenv("GOAUTHY_DATA_DIR")
	if profile != RhizaProfileDev && profile != RhizaProfileStandalone && profile != RhizaProfileCluster && profile != RhizaProfileStandaloneLocal {
		return rhiza.Config{}, fmt.Errorf("GOAUTHY_RHIZA_PROFILE must be %q, %q, %q, or %q", RhizaProfileStandalone, RhizaProfileDev, RhizaProfileCluster, RhizaProfileStandaloneLocal)
	}
	if clusterID == "" || nodeID == "" || dataDir == "" {
		return rhiza.Config{}, fmt.Errorf("GOAUTHY_CLUSTER_ID, GOAUTHY_NODE_ID, and GOAUTHY_DATA_DIR are required")
	}
	if cleaned := filepath.Clean(dataDir); cleaned == "." || cleaned == ".." || cleaned == string(filepath.Separator) {
		return rhiza.Config{}, fmt.Errorf("GOAUTHY_DATA_DIR must name a dedicated directory")
	}

	config := rhiza.Config{ClusterID: clusterID, NodeID: nodeID, DataDir: dataDir}
	tuning, err := parseRuntimeTuning(getenv)
	if err != nil {
		return rhiza.Config{}, err
	}
	if err := setRuntimeTuning(&config, tuning); err != nil {
		return rhiza.Config{}, err
	}
	requireObjectStore, err := optionalBool(getenv("GOAUTHY_RHIZA_REQUIRE_OBJECT_STORE"))
	if err != nil {
		return rhiza.Config{}, fmt.Errorf("GOAUTHY_RHIZA_REQUIRE_OBJECT_STORE: %w", err)
	}
	if requireObjectStore && profile == RhizaProfileDev {
		return rhiza.Config{}, fmt.Errorf("dev Rhiza profile does not support required object storage")
	}
	if profile == RhizaProfileStandaloneLocal {
		if getenv(rhizaCheckpointIntervalEnv) != "" {
			return rhiza.Config{}, fmt.Errorf("%s does not accept %s; Local checkpoint cadence uses the native 15-minute default", profile, rhizaCheckpointIntervalEnv)
		}
		for _, name := range rhizaClusterEnv {
			if getenv(name) != "" && !strings.HasPrefix(name, "GOAUTHY_RHIZA_OBJECT_STORE_") {
				return rhiza.Config{}, fmt.Errorf("%s does not accept %s", profile, name)
			}
		}
		config.Local = true
		// Zero enables these same Local defaults in Rhiza; it does not disable GC.
		config.ObjStoreGCInterval = time.Hour
		config.ObjStoreGCGracePeriod = 24 * time.Hour
		config.CheckpointRetainCount = 3
		return withObjectStore(config, getenv)
	}
	if profile == RhizaProfileDev || profile == RhizaProfileStandalone {
		objectStore := requireObjectStore
		for _, name := range rhizaClusterEnv {
			if getenv(name) != "" {
				if profile == RhizaProfileStandalone && (strings.HasPrefix(name, "GOAUTHY_RHIZA_OBJECT_STORE_") || name == rhizaCheckpointIntervalEnv) {
					objectStore = true
					continue
				}
				return rhiza.Config{}, fmt.Errorf("%s Rhiza profile does not accept %s", profile, name)
			}
		}
		if objectStore {
			return withObjectStore(config, getenv)
		}
		return config, nil
	}

	peerAddr := getenv("GOAUTHY_RHIZA_PEER_ADDR")
	if err := validateAddress(peerAddr); err != nil {
		return rhiza.Config{}, fmt.Errorf("GOAUTHY_RHIZA_PEER_ADDR: %w", err)
	}
	adminToken, legacyToken := getenv("GOAUTHY_RHIZA_ADMIN_TOKEN"), getenv("GOAUTHY_RHIZA_PEER_TOKEN")
	if adminToken != "" && legacyToken != "" {
		return rhiza.Config{}, fmt.Errorf("GOAUTHY_RHIZA_ADMIN_TOKEN and legacy GOAUTHY_RHIZA_PEER_TOKEN must not both be set")
	}
	if adminToken == "" {
		adminToken = legacyToken
	}
	if adminToken == "" {
		return rhiza.Config{}, fmt.Errorf("GOAUTHY_RHIZA_ADMIN_TOKEN is required for the cluster profile")
	}
	members, peerToken, err := parseMembers(getenv("GOAUTHY_RHIZA_MEMBERS"), clusterID, nodeID, adminToken)
	if err != nil {
		return rhiza.Config{}, err
	}
	config.PeerAddr = peerAddr
	config.AdminToken = adminToken
	config.PeerToken = peerToken
	config.Members = members
	return withObjectStore(config, getenv)
}

// withObjectStore keeps durable standalone and HA on the before-ack path.
// standalone-local S3 may explicitly opt into async archival. Before-ack
// treats DataDir as a disposable cache. Async needs local DataDir until a
// later archive sync completes. Encryption keys must be supplied separately.
func withObjectStore(config rhiza.Config, getenv func(string) string) (rhiza.Config, error) {
	for _, name := range unsupportedClusterObjectStoreEnv {
		if config.Local && (name == rhizaObjectStoreDurabilityEnv || name == rhizaObjectStoreSyncIntervalEnv) {
			continue
		}
		if getenv(name) != "" {
			return rhiza.Config{}, fmt.Errorf("Rhiza profile does not support %s; before-ack durability is fixed", name)
		}
	}
	bucket, prefix := getenv("GOAUTHY_RHIZA_OBJECT_STORE_BUCKET"), getenv("GOAUTHY_RHIZA_OBJECT_STORE_PREFIX")
	if bucket == "" || prefix == "" {
		return rhiza.Config{}, fmt.Errorf("GOAUTHY_RHIZA_OBJECT_STORE_BUCKET and GOAUTHY_RHIZA_OBJECT_STORE_PREFIX are required for durable storage")
	}
	checkpointInterval, err := parseCheckpointInterval(getenv(rhizaCheckpointIntervalEnv))
	if err != nil {
		return rhiza.Config{}, err
	}
	batchDelay, err := parseBatchDelay(getenv(rhizaObjectStoreBatchDelayEnv))
	if err != nil {
		return rhiza.Config{}, err
	}
	isHA := !config.Local && len(config.Members) >= 2
	rawComp := getenv(rhizaObjectStoreArchiveCompEnv)
	rawInline := getenv(rhizaObjectStoreArchiveInlineEnv)
	var archiveCompression bool
	if rawComp == "" {
		archiveCompression = isHA
	} else {
		archiveCompression, err = optionalBool(rawComp)
		if err != nil {
			return rhiza.Config{}, fmt.Errorf("%s: %w", rhizaObjectStoreArchiveCompEnv, err)
		}
	}
	var archiveInline bool
	if rawInline == "" {
		archiveInline = archiveCompression
	} else {
		archiveInline, err = optionalBool(rawInline)
		if err != nil {
			return rhiza.Config{}, fmt.Errorf("%s: %w", rhizaObjectStoreArchiveInlineEnv, err)
		}
	}
	if archiveInline && !archiveCompression {
		return rhiza.Config{}, fmt.Errorf("%s requires %s=true", rhizaObjectStoreArchiveInlineEnv, rhizaObjectStoreArchiveCompEnv)
	}
	if archiveCompression && !isHA {
		return rhiza.Config{}, fmt.Errorf("%s requires a new HA cluster profile", rhizaObjectStoreArchiveCompEnv)
	}
	provider := getenv("GOAUTHY_RHIZA_OBJECT_STORE_PROVIDER")
	if provider == "" {
		provider = "s3"
	}
	if provider != "s3" && provider != "gcs" {
		return rhiza.Config{}, fmt.Errorf("GOAUTHY_RHIZA_OBJECT_STORE_PROVIDER must be %q or %q", "s3", "gcs")
	}
	if provider == "gcs" {
		if config.Local && getenv(rhizaObjectStoreDurabilityEnv) != "" {
			return rhiza.Config{}, fmt.Errorf("%s is supported only for standalone-local S3", rhizaObjectStoreDurabilityEnv)
		}
		if config.Local && getenv(rhizaObjectStoreSyncIntervalEnv) != "" {
			return rhiza.Config{}, fmt.Errorf("%s is supported only for standalone-local S3 async durability", rhizaObjectStoreSyncIntervalEnv)
		}
		for _, name := range s3OnlyObjectStoreEnv {
			if getenv(name) != "" {
				return rhiza.Config{}, fmt.Errorf("GOAUTHY_RHIZA_OBJECT_STORE_PROVIDER=gcs does not support %s; use workload identity ADC", name)
			}
		}
		config.ObjStoreProvider = provider
		config.ObjStoreBucket = bucket
		config.ObjStorePrefix = prefix
		config.ObjStoreDurability = rhiza.ObjectStoreDurabilityBeforeAck
		config.ObjStoreBatchDelay = batchDelay
		if err := setArchiveCodecOptions(&config, archiveCompression, archiveInline); err != nil {
			return rhiza.Config{}, err
		}
		config.CheckpointInterval = checkpointInterval
		if err := validateBeforeAckWALTuning(config, getenv); err != nil {
			return rhiza.Config{}, err
		}
		return config, nil
	}
	endpoint := getenv("GOAUTHY_RHIZA_OBJECT_STORE_ENDPOINT")
	if endpoint != "" {
		if err := validateS3Endpoint(endpoint); err != nil {
			return rhiza.Config{}, fmt.Errorf("GOAUTHY_RHIZA_OBJECT_STORE_ENDPOINT: %w", err)
		}
	}
	accessKey, secretKey := getenv("GOAUTHY_RHIZA_OBJECT_STORE_ACCESS_KEY"), getenv("GOAUTHY_RHIZA_OBJECT_STORE_SECRET_KEY")
	if (accessKey == "") != (secretKey == "") {
		return rhiza.Config{}, fmt.Errorf("GOAUTHY_RHIZA_OBJECT_STORE_ACCESS_KEY and GOAUTHY_RHIZA_OBJECT_STORE_SECRET_KEY must be set together")
	}
	insecure, err := optionalBool(getenv("GOAUTHY_RHIZA_OBJECT_STORE_INSECURE"))
	if err != nil {
		return rhiza.Config{}, fmt.Errorf("GOAUTHY_RHIZA_OBJECT_STORE_INSECURE: %w", err)
	}
	if getenv("GOAUTHY_RHIZA_OBJECT_STORE_SESSION_TOKEN") != "" && accessKey == "" {
		return rhiza.Config{}, fmt.Errorf("GOAUTHY_RHIZA_OBJECT_STORE_SESSION_TOKEN requires static access credentials")
	}
	durability, syncInterval, err := localS3Durability(getenv)
	if err != nil {
		return rhiza.Config{}, err
	}

	config.ObjStoreProvider = provider
	config.ObjStoreEndpoint = endpoint
	config.ObjStoreBucket = bucket
	config.ObjStorePrefix = prefix
	config.ObjStoreRegion = getenv("GOAUTHY_RHIZA_OBJECT_STORE_REGION")
	config.ObjStoreInsecure = insecure
	config.ObjStoreAccessKey = accessKey
	config.ObjStoreSecretKey = secretKey
	config.ObjStoreSessionToken = getenv("GOAUTHY_RHIZA_OBJECT_STORE_SESSION_TOKEN")
	config.ObjStoreDurability = durability
	config.ObjStoreSyncInterval = syncInterval
	config.ObjStoreBatchDelay = batchDelay
	if err := setArchiveCodecOptions(&config, archiveCompression, archiveInline); err != nil {
		return rhiza.Config{}, err
	}
	config.CheckpointInterval = checkpointInterval
	if err := validateBeforeAckWALTuning(config, getenv); err != nil {
		return rhiza.Config{}, err
	}
	return config, nil
}

func validateBeforeAckWALTuning(config rhiza.Config, getenv func(string) string) error {
	if config.ObjStoreDurability != rhiza.ObjectStoreDurabilityBeforeAck {
		return nil
	}
	if getenv(rhizaWALGroupCommitDelayEnv) != "" {
		return fmt.Errorf("%s is not supported with before-ack object-store durability", rhizaWALGroupCommitDelayEnv)
	}
	if getenv(rhizaWALAsyncPeriodicSyncEnv) != "" {
		return fmt.Errorf("%s is not supported with before-ack object-store durability", rhizaWALAsyncPeriodicSyncEnv)
	}
	return nil
}

type rhizaRuntimeTuning struct {
	WALSyncInterval      time.Duration
	WALGroupCommitDelay  time.Duration
	WALAsyncPeriodicSync bool
}

func (t rhizaRuntimeTuning) isZero() bool {
	return t == (rhizaRuntimeTuning{})
}

func parseRuntimeTuning(getenv func(string) string) (rhizaRuntimeTuning, error) {
	var t rhizaRuntimeTuning
	var err error
	if t.WALSyncInterval, err = parseOptionalDurationRange(getenv(rhizaWALSyncIntervalEnv), rhizaWALSyncIntervalEnv, 10*time.Millisecond, time.Minute); err != nil {
		return rhizaRuntimeTuning{}, err
	}
	if t.WALGroupCommitDelay, err = parseOptionalDurationRange(getenv(rhizaWALGroupCommitDelayEnv), rhizaWALGroupCommitDelayEnv, 0, 10*time.Millisecond); err != nil {
		return rhizaRuntimeTuning{}, err
	}
	if t.WALAsyncPeriodicSync, err = optionalBool(getenv(rhizaWALAsyncPeriodicSyncEnv)); err != nil {
		return rhizaRuntimeTuning{}, fmt.Errorf("%s: %w", rhizaWALAsyncPeriodicSyncEnv, err)
	}
	return t, nil
}

func parseOptionalDurationRange(raw, name string, minVal, maxVal time.Duration) (time.Duration, error) {
	if raw == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < minVal || d > maxVal {
		return 0, fmt.Errorf("%s must be a duration between %s and %s", name, minVal, maxVal)
	}
	return d, nil
}

func localS3Durability(getenv func(string) string) (rhiza.ObjectStoreDurability, time.Duration, error) {
	durability := getenv(rhizaObjectStoreDurabilityEnv)
	switch durability {
	case "", string(rhiza.ObjectStoreDurabilityBeforeAck):
		if getenv(rhizaObjectStoreSyncIntervalEnv) != "" {
			return "", 0, fmt.Errorf("%s requires %s=async", rhizaObjectStoreSyncIntervalEnv, rhizaObjectStoreDurabilityEnv)
		}
		return rhiza.ObjectStoreDurabilityBeforeAck, 0, nil
	case string(rhiza.ObjectStoreDurabilityAsync):
		interval, err := parseAsyncSyncInterval(getenv(rhizaObjectStoreSyncIntervalEnv))
		if err != nil {
			return "", 0, err
		}
		return rhiza.ObjectStoreDurabilityAsync, interval, nil
	default:
		return "", 0, fmt.Errorf("%s must be %q or %q", rhizaObjectStoreDurabilityEnv, rhiza.ObjectStoreDurabilityBeforeAck, rhiza.ObjectStoreDurabilityAsync)
	}
}

func parseAsyncSyncInterval(raw string) (time.Duration, error) {
	if raw == "" {
		return rhizaAsyncSyncIntervalDefault, nil
	}
	interval, err := time.ParseDuration(raw)
	if err != nil || interval < rhizaAsyncSyncIntervalMin || interval > rhizaAsyncSyncIntervalMax {
		return 0, fmt.Errorf("%s must be a duration between %s and %s", rhizaObjectStoreSyncIntervalEnv, rhizaAsyncSyncIntervalMin, rhizaAsyncSyncIntervalMax)
	}
	return interval, nil
}

func parseBatchDelay(raw string) (time.Duration, error) {
	if raw == "" {
		return 0, nil
	}
	delay, err := time.ParseDuration(raw)
	if err != nil || delay < 0 || delay > rhizaBatchDelayMax {
		return 0, fmt.Errorf("%s must be a duration between 0 and %s", rhizaObjectStoreBatchDelayEnv, rhizaBatchDelayMax)
	}
	return delay, nil
}

func parseCheckpointInterval(raw string) (time.Duration, error) {
	if raw == "" {
		return 0, nil
	}
	interval, err := time.ParseDuration(raw)
	if err != nil || interval < rhizaCheckpointIntervalMin || interval > rhizaCheckpointIntervalMax {
		return 0, fmt.Errorf("%s must be a duration between %s and %s", rhizaCheckpointIntervalEnv, rhizaCheckpointIntervalMin, rhizaCheckpointIntervalMax)
	}
	return interval, nil
}

func parseMembers(raw, clusterID, nodeID, adminToken string) ([]rhiza.Member, string, error) {
	var inputs []struct {
		ID          rhiza.NodeID `json:"node_id"`
		URL         string       `json:"url"`
		PeerURL     string       `json:"peer_url"`
		LogURL      string       `json:"log_url"`
		WALIdentity string       `json:"wal_identity"`
		Token       string       `json:"token"`
	}
	if err := json.Unmarshal([]byte(raw), &inputs); err != nil || len(inputs) != 3 {
		return nil, "", fmt.Errorf("GOAUTHY_RHIZA_MEMBERS must be a JSON array with exactly three members")
	}
	members := make([]rhiza.Member, 0, len(inputs))
	seen := make(map[string]struct{}, len(inputs))
	seenURLs := make(map[string]struct{}, len(inputs))
	seenTokens := make(map[string]struct{}, len(inputs))
	local := false
	var peerToken string
	for i, input := range inputs {
		id := string(input.ID)
		if id == "" {
			return nil, "", fmt.Errorf("GOAUTHY_RHIZA_MEMBERS[%d] has an empty node_id", i)
		}
		if _, ok := seen[id]; ok {
			return nil, "", fmt.Errorf("GOAUTHY_RHIZA_MEMBERS has duplicate node_id %q", id)
		}
		seen[id] = struct{}{}
		local = local || id == nodeID
		if input.Token == "" {
			return nil, "", fmt.Errorf("GOAUTHY_RHIZA_MEMBERS[%d] has an empty voter token", i)
		}
		if input.Token == adminToken {
			return nil, "", fmt.Errorf("GOAUTHY_RHIZA_ADMIN_TOKEN must differ from voter token for %s", id)
		}
		if _, ok := seenTokens[input.Token]; ok {
			return nil, "", fmt.Errorf("GOAUTHY_RHIZA_MEMBERS has duplicate voter token")
		}
		seenTokens[input.Token] = struct{}{}
		if err := validatePeerURL(input.PeerURL); err != nil {
			return nil, "", fmt.Errorf("GOAUTHY_RHIZA_MEMBERS[%d].peer_url: %w", i, err)
		}
		for _, endpoint := range []struct {
			name  string
			value string
		}{{"peer_url", input.PeerURL}, {"url", input.URL}, {"log_url", input.LogURL}} {
			if endpoint.value == "" {
				continue
			}
			if _, ok := seenURLs[endpoint.value]; ok {
				return nil, "", fmt.Errorf("GOAUTHY_RHIZA_MEMBERS has duplicate %s %q", endpoint.name, endpoint.value)
			}
			seenURLs[endpoint.value] = struct{}{}
		}
		members = append(members, rhiza.Member{
			ID: input.ID, URL: input.URL, PeerURL: input.PeerURL, LogURL: input.LogURL,
			PublicKey: rhiza.PeerPublicKey(clusterID, id, input.Token), WALIdentity: input.WALIdentity,
		})
		if id == nodeID {
			peerToken = input.Token
		}
	}
	if !local {
		return nil, "", fmt.Errorf("GOAUTHY_NODE_ID %q is not a cluster member", nodeID)
	}
	return members, peerToken, nil
}

func validateAddress(address string) error {
	if address == "" {
		return fmt.Errorf("is required")
	}
	_, port, err := net.SplitHostPort(address)
	if err != nil || port == "" {
		return fmt.Errorf("must be host:port")
	}
	return nil
}

func validatePeerURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "quic" || u.Host == "" || u.Path != "" {
		return fmt.Errorf("must be a quic://host:port URL")
	}
	return validateAddress(u.Host)
}

func validateS3Endpoint(raw string) error {
	u, err := url.Parse("//" + raw)
	if err != nil || u.Host != raw || u.Hostname() == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("must be a host or host:port without a URL scheme or path")
	}
	return nil
}

func optionalBool(raw string) (bool, error) {
	if raw == "" {
		return false, nil
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("must be a boolean")
	}
	return value, nil
}

const (
	defaultRhizaStartupTimeout = 10 * time.Minute
	maxRhizaStartupTimeout     = time.Hour
)

// RhizaStartupTimeoutFromEnv parses GOAUTHY_RHIZA_STARTUP_TIMEOUT (1s..1h,
// defaulting to 10m) for both the main server and goauthy-rhiza-init.
func RhizaStartupTimeoutFromEnv(getenv func(string) string) (time.Duration, error) {
	if getenv == nil {
		return 0, fmt.Errorf("rhiza startup timeout requires environment reader")
	}
	raw := getenv("GOAUTHY_RHIZA_STARTUP_TIMEOUT")
	if raw == "" {
		return defaultRhizaStartupTimeout, nil
	}
	timeout, err := time.ParseDuration(raw)
	if err != nil || timeout < time.Second || timeout > maxRhizaStartupTimeout {
		return 0, fmt.Errorf("GOAUTHY_RHIZA_STARTUP_TIMEOUT must be between 1s and 1h")
	}
	return timeout, nil
}
