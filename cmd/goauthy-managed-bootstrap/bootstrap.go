package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mrchypark/rhiza/pkg/operator"
	"github.com/mrchypark/rhiza/pkg/quepaxa"
)

const (
	defaultRuntimeProfilePath         = operator.V1Alpha2ManagedRuntimeProfilePath
	defaultGoauthyIssuer              = "http://127.0.0.1:18080"
	defaultActiveMasterKeyID          = "dev-1"
	defaultBootstrapClientID          = "goauthy-dev"
	defaultDCRAllowedScopes           = "openid goauthy.read"
	defaultDCRDefaultScopes           = "openid"
	defaultBootstrapAllowedResources  = `["https://api.example.test/v1"]`
	defaultBootstrapPostLogoutURIs    = `["http://localhost:5555/logout?from=goauthy"]`
	defaultSigningKeyRotationPeriod   = "720h"
	defaultBrowserSessionIdleTimeout  = "90m"
	defaultBootstrapTimeout           = 5 * time.Minute
	bootstrapPollInterval             = time.Second
	goauthySecretsName                = "goauthy-secrets"
	goauthySoftwareStatementTrustName = "goauthy-software-statement-trust"
)

type kubeClient interface {
	Get(ctx context.Context, apiPath string, out any) error
	Post(ctx context.Context, apiPath string, value any, out any) error
}

// BootstrapConfig holds runtime configuration for the managed HA bootstrapper.
type BootstrapConfig struct {
	Namespace                 string
	ClusterName               string
	RuntimeProfilePath        string
	Issuer                    string
	ActiveMasterKeyID         string
	BootstrapClientID         string
	DCRAllowedScopes          string
	DCRDefaultScopes          string
	BootstrapAllowedResources string
	BootstrapPostLogoutURIs   string
	SigningKeyRotationPeriod  string
	BrowserSessionIdleTimeout string
	Timeout                   time.Duration
}

func bootstrapConfigFromEnv(getenv func(string) string) (BootstrapConfig, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	ns := strings.TrimSpace(getenv("POD_NAMESPACE"))
	if ns == "" {
		return BootstrapConfig{}, errors.New("POD_NAMESPACE is required")
	}
	clusterName := strings.TrimSpace(getenv("RHIZA_CLUSTER_NAME"))
	if clusterName == "" {
		return BootstrapConfig{}, errors.New("RHIZA_CLUSTER_NAME is required")
	}
	timeout := defaultBootstrapTimeout
	if raw := strings.TrimSpace(getenv("GOAUTHY_BOOTSTRAP_TIMEOUT")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return BootstrapConfig{}, fmt.Errorf("invalid GOAUTHY_BOOTSTRAP_TIMEOUT %q", raw)
		}
		timeout = d
	}
	return BootstrapConfig{
		Namespace:                 ns,
		ClusterName:               clusterName,
		RuntimeProfilePath:        envOrDefault(getenv, "RHIZA_RUNTIME_PROFILE", defaultRuntimeProfilePath),
		Issuer:                    envOrDefault(getenv, "GOAUTHY_ISSUER", defaultGoauthyIssuer),
		ActiveMasterKeyID:         envOrDefault(getenv, "GOAUTHY_ACTIVE_MASTER_KEY_ID", defaultActiveMasterKeyID),
		BootstrapClientID:         envOrDefault(getenv, "GOAUTHY_BOOTSTRAP_CLIENT_ID", defaultBootstrapClientID),
		DCRAllowedScopes:          envOrDefault(getenv, "GOAUTHY_DCR_ALLOWED_SCOPES", defaultDCRAllowedScopes),
		DCRDefaultScopes:          envOrDefault(getenv, "GOAUTHY_DCR_DEFAULT_SCOPES", defaultDCRDefaultScopes),
		BootstrapAllowedResources: envOrDefault(getenv, "GOAUTHY_BOOTSTRAP_ALLOWED_RESOURCES", defaultBootstrapAllowedResources),
		BootstrapPostLogoutURIs:   envOrDefault(getenv, "GOAUTHY_BOOTSTRAP_POST_LOGOUT_REDIRECT_URIS", defaultBootstrapPostLogoutURIs),
		SigningKeyRotationPeriod:  envOrDefault(getenv, "GOAUTHY_SIGNING_KEY_ROTATION_PERIOD", defaultSigningKeyRotationPeriod),
		BrowserSessionIdleTimeout: envOrDefault(getenv, "GOAUTHY_BROWSER_SESSION_IDLE_TIMEOUT", defaultBrowserSessionIdleTimeout),
		Timeout:                   timeout,
	}, nil
}

// SecretInventory captures which GoAuthy secret keys exist in Kubernetes.
type SecretInventory struct {
	MasterKeys               []string
	HasDCRRegistrationToken  bool
	HasAPIKeyBootstrap       bool
	HasBootstrapUserPassword bool
	HasSoftwareStatement     bool
}

type k8sObjectMeta struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace"`
	UID               string            `json:"uid"`
	ResourceVersion   string            `json:"resourceVersion"`
	DeletionTimestamp *string           `json:"deletionTimestamp"`
	Labels            map[string]string `json:"labels"`
	OwnerReferences   []k8sOwnerRef     `json:"ownerReferences"`
}

type k8sOwnerRef struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
	Controller *bool  `json:"controller"`
}

type k8sSecret struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   k8sObjectMeta     `json:"metadata"`
	Data       map[string][]byte `json:"data"`
}

func loadRuntimeProfile(path string) (operator.V1Alpha2RuntimeProfile, error) {
	f, err := os.Open(path)
	if err != nil {
		return operator.V1Alpha2RuntimeProfile{}, fmt.Errorf("open runtime profile %q: %w", path, err)
	}
	profile, decErr := operator.DecodeV1Alpha2RuntimeProfile(f)
	closeErr := f.Close()
	if err := errors.Join(decErr, closeErr); err != nil {
		return operator.V1Alpha2RuntimeProfile{}, fmt.Errorf("decode runtime profile %q: %w", path, err)
	}
	return profile, nil
}

func runBootstrap(
	ctx context.Context,
	kube kubeClient,
	store *operator.V1Alpha2StatusStore,
	ensureBucket func(context.Context, operator.V1Alpha2RuntimeProfile) error,
	cfg BootstrapConfig,
	logger *slog.Logger,
) error {
	if kube == nil || store == nil {
		return errors.New("kubernetes client and status store are required")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultBootstrapTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	profile, err := loadRuntimeProfile(cfg.RuntimeProfilePath)
	if err != nil {
		return err
	}

	clusterPath := "/apis/rhiza.mrchypark.dev/v1alpha2/namespaces/" + url.PathEscape(cfg.Namespace) + "/rhizaclusters/" + url.PathEscape(cfg.ClusterName)
	var clusterObj map[string]json.RawMessage
	if err := kube.Get(runCtx, clusterPath, &clusterObj); err != nil {
		return fmt.Errorf("get RhizaCluster %s/%s: %w", cfg.Namespace, cfg.ClusterName, err)
	}
	clusterBytes, err := json.Marshal(clusterObj)
	if err != nil {
		return fmt.Errorf("marshal RhizaCluster: %w", err)
	}
	cluster, err := operator.DecodeV1Alpha2Cluster(clusterBytes)
	if err != nil {
		return fmt.Errorf("decode RhizaCluster %s/%s: %w", cfg.Namespace, cfg.ClusterName, err)
	}
	metaBytes, _ := json.Marshal(cluster.Metadata)
	var crMeta k8sObjectMeta
	if err := json.Unmarshal(metaBytes, &crMeta); err != nil {
		return fmt.Errorf("decode RhizaCluster metadata: %w", err)
	}
	if crMeta.Name != cfg.ClusterName || crMeta.Namespace != cfg.Namespace || crMeta.UID == "" || crMeta.DeletionTimestamp != nil {
		return fmt.Errorf("invalid RhizaCluster metadata for %s/%s", cfg.Namespace, cfg.ClusterName)
	}
	if cluster.Spec.ApplicationProtocol != profile.ApplicationProtocol {
		return fmt.Errorf("RhizaCluster applicationProtocol %q differs from runtime profile %q", cluster.Spec.ApplicationProtocol, profile.ApplicationProtocol)
	}
	if cluster.Spec.GenesisIntent == nil || *cluster.Spec.GenesisIntent != "Create" {
		return errors.New("RhizaCluster requires genesisIntent Create")
	}
	if cluster.Spec.VoterCount < 3 {
		return fmt.Errorf("RhizaCluster voterCount %d must be at least 3", cluster.Spec.VoterCount)
	}
	ref := operator.V1Alpha2ClusterRef{
		Name:      crMeta.Name,
		Namespace: crMeta.Namespace,
		UID:       crMeta.UID,
	}

	statusObj := map[string]json.RawMessage{}
	if len(cluster.Status) > 0 && string(cluster.Status) != "null" {
		if err := json.Unmarshal(cluster.Status, &statusObj); err != nil {
			return fmt.Errorf("decode RhizaCluster status: %w", err)
		}
	}
	if _, hasGenesis := statusObj["genesis"]; hasGenesis {
		snap, err := store.Load(runCtx, ref)
		if err != nil {
			return fmt.Errorf("verify existing genesis status: %w", err)
		}
		if _, err := snap.BootstrapPlan(); err != nil {
			return fmt.Errorf("verify existing bootstrapPlan: %w", err)
		}
		if logger != nil {
			logger.Info("RhizaCluster already initialized", "cluster", ref.Name, "uid", ref.UID)
		}
		return nil
	}

	if ensureBucket != nil {
		if err := ensureBucket(runCtx, profile); err != nil {
			return err
		}
	}

	if err := verifyManagedHostServiceAccount(runCtx, kube, ref.Namespace); err != nil {
		return err
	}
	secrets, err := inspectSecretInventory(runCtx, kube, ref.Namespace, cfg.ActiveMasterKeyID)
	if err != nil {
		return err
	}

	depName, err := operator.V1Alpha2GenesisDeploymentName(ref.UID)
	if err != nil {
		return fmt.Errorf("derive genesis deployment name: %w", err)
	}
	desiredDep, err := buildGenesisDeployment(ref, depName, cluster.Spec, profile, cfg, secrets)
	if err != nil {
		return err
	}

	depMeta, err := ensureGenesisDeployment(runCtx, kube, ref, depName, desiredDep)
	if err != nil {
		return err
	}
	if logger != nil {
		logger.Info("ensured generation-0 deployment", "deployment", depName, "uid", depMeta.UID, "replicas", cluster.Spec.VoterCount)
	}

	for {
		members, err := pollBootstrapMembers(runCtx, kube, ref, depName, depMeta.UID, profile.PeerPort, int(cluster.Spec.VoterCount), logger)
		if err != nil {
			return err
		}
		assignment, bootstrap, err := operator.BuildV1Alpha2RuntimePlan(ref, cluster.Spec.LogicalID, depMeta.UID, profile, members)
		if err != nil {
			return fmt.Errorf("build runtime plan: %w", err)
		}

		// Re-verify members and Deployment resourceVersion immediately prior to genesis commit.
		again, err := collectBootstrapMembers(runCtx, kube, ref, depName, depMeta.UID, profile.PeerPort, int(cluster.Spec.VoterCount))
		if err != nil || !reflect.DeepEqual(members, again) {
			if logger != nil {
				logger.Info("bootstrap members changed before genesis commit, retrying", "error", err)
			}
			if err := sleepContext(runCtx, bootstrapPollInterval); err != nil {
				return err
			}
			continue
		}
		latestMeta, err := getGenesisDeploymentMeta(runCtx, kube, ref, depName)
		if err != nil {
			return err
		}
		if latestMeta.UID != depMeta.UID || latestMeta.ResourceVersion != depMeta.ResourceVersion {
			depMeta = latestMeta
			if logger != nil {
				logger.Info("deployment resourceVersion changed before genesis commit, retrying", "rv", depMeta.ResourceVersion)
			}
			if err := sleepContext(runCtx, bootstrapPollInterval); err != nil {
				return err
			}
			continue
		}

		_, err = operator.InitializeV1Alpha2AuthorityWithExpectedBootstrap(
			runCtx, store, ref, depName, cluster.Spec, depMeta.UID, depMeta.ResourceVersion, assignment, bootstrap,
		)
		if err != nil {
			if errors.Is(err, operator.ErrV1Alpha2StatusConflict) {
				snap, loadErr := store.Load(runCtx, ref)
				if loadErr == nil {
					if _, planErr := snap.BootstrapPlan(); planErr == nil {
						if logger != nil {
							logger.Info("RhizaCluster genesis committed concurrently", "cluster", ref.Name, "uid", ref.UID)
						}
						return nil
					}
				}
				if logger != nil {
					logger.Warn("status conflict during genesis commit, retrying", "error", err)
				}
				if sleepErr := sleepContext(runCtx, bootstrapPollInterval); sleepErr != nil {
					return sleepErr
				}
				continue
			}
			return fmt.Errorf("commit genesis authority: %w", err)
		}
		if logger != nil {
			logger.Info("committed RhizaCluster genesis", "cluster", ref.Name, "uid", ref.UID, "deployment", depName, "voters", len(members))
		}
		return nil
	}
}

func verifyManagedHostServiceAccount(ctx context.Context, kube kubeClient, ns string) error {
	var sa struct {
		APIVersion string        `json:"apiVersion"`
		Kind       string        `json:"kind"`
		Metadata   k8sObjectMeta `json:"metadata"`
	}
	apiPath := "/api/v1/namespaces/" + url.PathEscape(ns) + "/serviceaccounts/" + operator.V1Alpha2ManagedHostServiceAccount
	if err := kube.Get(ctx, apiPath, &sa); err != nil {
		return fmt.Errorf("get ServiceAccount %s/%s: %w", ns, operator.V1Alpha2ManagedHostServiceAccount, err)
	}
	if sa.APIVersion != "v1" || sa.Kind != "ServiceAccount" || sa.Metadata.Name != operator.V1Alpha2ManagedHostServiceAccount || sa.Metadata.Namespace != ns || sa.Metadata.UID == "" || sa.Metadata.DeletionTimestamp != nil {
		return fmt.Errorf("invalid ServiceAccount %s/%s", ns, operator.V1Alpha2ManagedHostServiceAccount)
	}
	return nil
}

func inspectSecretInventory(ctx context.Context, kube kubeClient, ns, activeMasterKeyID string) (SecretInventory, error) {
	var sec k8sSecret
	secretPath := "/api/v1/namespaces/" + url.PathEscape(ns) + "/secrets/" + goauthySecretsName
	if err := kube.Get(ctx, secretPath, &sec); err != nil {
		return SecretInventory{}, fmt.Errorf("get Secret %s/%s: %w", ns, goauthySecretsName, err)
	}
	if len(sec.Data["oauth-hmac"]) == 0 {
		return SecretInventory{}, fmt.Errorf("Secret %s missing required key oauth-hmac", goauthySecretsName)
	}
	if len(sec.Data["bootstrap-client"]) == 0 {
		return SecretInventory{}, fmt.Errorf("Secret %s missing required key bootstrap-client", goauthySecretsName)
	}
	if len(sec.Data[activeMasterKeyID]) == 0 {
		return SecretInventory{}, fmt.Errorf("Secret %s missing active master key %q", goauthySecretsName, activeMasterKeyID)
	}

	var masterKeys []string
	for key, val := range sec.Data {
		if len(val) == 0 {
			continue
		}
		if key == activeMasterKeyID || strings.HasPrefix(key, "dev-") || strings.HasPrefix(key, "key-") {
			if validSecretKeyName(key) {
				masterKeys = append(masterKeys, key)
			}
		}
	}
	slices.Sort(masterKeys)

	inv := SecretInventory{
		MasterKeys:               masterKeys,
		HasDCRRegistrationToken:  len(sec.Data["dcr-registration-token"]) > 0,
		HasAPIKeyBootstrap:       len(sec.Data["api-key-bootstrap"]) > 0,
		HasBootstrapUserPassword: len(sec.Data["bootstrap-user-password-phc"]) > 0,
	}

	var trustSec k8sSecret
	trustPath := "/api/v1/namespaces/" + url.PathEscape(ns) + "/secrets/" + goauthySoftwareStatementTrustName
	if err := kube.Get(ctx, trustPath, &trustSec); err == nil {
		if len(trustSec.Data["trust.json"]) > 0 {
			inv.HasSoftwareStatement = true
		}
	} else {
		var apiErr *operator.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
			return SecretInventory{}, fmt.Errorf("get Secret %s/%s: %w", ns, goauthySoftwareStatementTrustName, err)
		}
	}
	return inv, nil
}

func validSecretKeyName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isValid := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !isValid {
			return false
		}
	}
	return true
}

func buildGenesisDeployment(
	ref operator.V1Alpha2ClusterRef,
	depName string,
	spec operator.V1Alpha2ClusterSpec,
	profile operator.V1Alpha2RuntimeProfile,
	cfg BootstrapConfig,
	secrets SecretInventory,
) (map[string]any, error) {
	if len(spec.Workload.PodTemplate.Spec.Containers) != 1 {
		return nil, fmt.Errorf("managed HA requires exactly 1 application container, got %d", len(spec.Workload.PodTemplate.Spec.Containers))
	}
	appContainer := spec.Workload.PodTemplate.Spec.Containers[0]
	initContainers, err := operator.V1Alpha2BootstrapInitContainers(profile.InitImage, ref.UID, ref.Name)
	if err != nil {
		return nil, fmt.Errorf("build bootstrap initContainers: %w", err)
	}
	for i := range initContainers {
		initContainers[i]["imagePullPolicy"] = "IfNotPresent"
	}

	secretItems := make([]map[string]any, 0, len(secrets.MasterKeys)+5)
	for _, key := range secrets.MasterKeys {
		secretItems = append(secretItems, map[string]any{
			"key":  key,
			"path": "master-keys/" + key,
		})
	}
	secretItems = append(secretItems,
		map[string]any{"key": "oauth-hmac", "path": "oauth-hmac"},
		map[string]any{"key": "bootstrap-client", "path": "bootstrap-client"},
	)

	env := []map[string]any{
		{"name": "GOAUTHY_MANAGED_HA", "value": "true"},
		{"name": "RHIZA_CLUSTER_NAME", "value": ref.Name},
		{"name": "RHIZA_CLUSTER_UID", "value": ref.UID},
		{"name": "POD_NAMESPACE", "valueFrom": map[string]any{"fieldRef": map[string]any{"apiVersion": "v1", "fieldPath": "metadata.namespace"}}},
		{"name": "POD_NAME", "valueFrom": map[string]any{"fieldRef": map[string]any{"apiVersion": "v1", "fieldPath": "metadata.name"}}},
		{"name": "POD_UID", "valueFrom": map[string]any{"fieldRef": map[string]any{"apiVersion": "v1", "fieldPath": "metadata.uid"}}},
		{"name": "GOAUTHY_LISTEN_ADDR", "value": ":8080"},
		{"name": "GOAUTHY_ISSUER", "value": cfg.Issuer},
		{"name": "SQLITE_TMPDIR", "value": "/tmp"},
		{"name": "GOAUTHY_SIGNING_KEY_ROTATION_PERIOD", "value": cfg.SigningKeyRotationPeriod},
		{"name": "GOAUTHY_BROWSER_SESSION_IDLE_TIMEOUT", "value": cfg.BrowserSessionIdleTimeout},
		{"name": "GOAUTHY_MASTER_KEY_DIR", "value": "/run/secrets/master-keys"},
		{"name": "GOAUTHY_ACTIVE_MASTER_KEY_ID", "value": cfg.ActiveMasterKeyID},
		{"name": "GOAUTHY_OAUTH_HMAC_SECRET_FILE", "value": "/run/secrets/oauth-hmac"},
		{"name": "GOAUTHY_BOOTSTRAP_CLIENT_ID", "value": cfg.BootstrapClientID},
		{"name": "GOAUTHY_BOOTSTRAP_CLIENT_SECRET_FILE", "value": "/run/secrets/bootstrap-client"},
		{"name": "GOAUTHY_DCR_ALLOWED_SCOPES", "value": cfg.DCRAllowedScopes},
		{"name": "GOAUTHY_DCR_DEFAULT_SCOPES", "value": cfg.DCRDefaultScopes},
		{"name": "GOAUTHY_RFC8252_LOOPBACK_REDIRECTS", "value": "false"},
		{"name": "GOAUTHY_BOOTSTRAP_CLIENT_CREDENTIALS_TOKEN_LIFETIME", "value": "1h"},
		{"name": "GOAUTHY_BOOTSTRAP_POST_LOGOUT_REDIRECT_URIS", "value": cfg.BootstrapPostLogoutURIs},
		{"name": "GOAUTHY_BOOTSTRAP_ALLOWED_RESOURCES", "value": cfg.BootstrapAllowedResources},
		{"name": "GOAUTHY_BOOTSTRAP_USER", "value": "admin"},
		{"name": "GOAUTHY_BOOTSTRAP_USER_SUBJECT", "value": "bootstrap-admin"},
	}

	volumeMounts := []map[string]any{
		{"name": operator.V1Alpha2BootstrapVolume, "mountPath": operator.V1Alpha2BootstrapDataDir},
		{"name": "tmp", "mountPath": "/tmp"},
		{"name": operator.V1Alpha2ManagedRuntimeProfileVolume, "mountPath": "/etc/rhiza/managed", "readOnly": true},
		{"name": "secrets", "mountPath": "/run/secrets/master-keys", "subPath": "master-keys", "readOnly": true},
		{"name": "secrets", "mountPath": "/run/secrets/oauth-hmac", "subPath": "oauth-hmac", "readOnly": true},
		{"name": "secrets", "mountPath": "/run/secrets/bootstrap-client", "subPath": "bootstrap-client", "readOnly": true},
	}

	if secrets.HasDCRRegistrationToken {
		secretItems = append(secretItems, map[string]any{"key": "dcr-registration-token", "path": "dcr-registration-token"})
		volumeMounts = append(volumeMounts, map[string]any{
			"name": "secrets", "mountPath": "/run/secrets/dcr-registration-token", "subPath": "dcr-registration-token", "readOnly": true,
		})
		env = append(env, map[string]any{
			"name": "GOAUTHY_DCR_REGISTRATION_TOKEN_FILE", "value": "/run/secrets/dcr-registration-token",
		})
	}
	if secrets.HasAPIKeyBootstrap {
		secretItems = append(secretItems, map[string]any{"key": "api-key-bootstrap", "path": "api-key-bootstrap"})
		volumeMounts = append(volumeMounts, map[string]any{
			"name": "secrets", "mountPath": "/run/secrets/api-key-bootstrap", "subPath": "api-key-bootstrap", "readOnly": true,
		})
		env = append(env, map[string]any{
			"name": "GOAUTHY_API_KEY_BOOTSTRAP_FILE", "value": "/run/secrets/api-key-bootstrap",
		})
	}
	if secrets.HasBootstrapUserPassword {
		secretItems = append(secretItems, map[string]any{"key": "bootstrap-user-password-phc", "path": "bootstrap-user-password-phc"})
		volumeMounts = append(volumeMounts, map[string]any{
			"name": "secrets", "mountPath": "/run/secrets/bootstrap-user-password-phc", "subPath": "bootstrap-user-password-phc", "readOnly": true,
		})
		env = append(env, map[string]any{
			"name": "GOAUTHY_BOOTSTRAP_USER_PASSWORD_PHC_FILE", "value": "/run/secrets/bootstrap-user-password-phc",
		})
	}

	volumes := []map[string]any{
		{"name": operator.V1Alpha2BootstrapVolume, "emptyDir": map[string]any{"sizeLimit": operator.V1Alpha2ManagedDataSizeLimit}},
		{"name": "tmp", "emptyDir": map[string]any{"sizeLimit": "64Mi"}},
		{
			"name": operator.V1Alpha2ManagedRuntimeProfileVolume,
			"secret": map[string]any{
				"secretName":  profile.ProfileSecretName,
				"defaultMode": 288,
				"items": []map[string]any{
					{"key": operator.V1Alpha2ManagedRuntimeProfileKey, "path": operator.V1Alpha2ManagedRuntimeProfileKey},
				},
			},
		},
		{
			"name": "secrets",
			"secret": map[string]any{
				"secretName":  goauthySecretsName,
				"defaultMode": 288,
				"items":       secretItems,
			},
		},
	}

	if secrets.HasSoftwareStatement {
		volumes = append(volumes, map[string]any{
			"name": "software-statement-trust",
			"secret": map[string]any{
				"secretName":  goauthySoftwareStatementTrustName,
				"defaultMode": 288,
				"items": []map[string]any{
					{"key": "trust.json", "path": "trust.json"},
				},
			},
		})
		volumeMounts = append(volumeMounts, map[string]any{
			"name": "software-statement-trust", "mountPath": "/run/secrets/software-statement-trust/trust.json", "subPath": "trust.json", "readOnly": true,
		})
		env = append(env, map[string]any{
			"name": "GOAUTHY_DCR_SOFTWARE_STATEMENT_TRUST_FILE", "value": "/run/secrets/software-statement-trust/trust.json",
		})
	}

	mainContainer := map[string]any{
		"name":            appContainer.Name,
		"image":           appContainer.Image,
		"imagePullPolicy": "IfNotPresent",
		"ports": []map[string]any{
			{"name": "http", "containerPort": 8080, "protocol": "TCP"},
			{"name": "peer", "containerPort": profile.PeerPort, "protocol": "UDP"},
		},
		"env":             env,
		"securityContext": operator.V1Alpha2ManagedContainerSecurity(),
		"resources":       operator.V1Alpha2ManagedResources(false),
		"startupProbe": map[string]any{
			"httpGet":          map[string]any{"path": "/livez", "port": "http"},
			"periodSeconds":    5,
			"failureThreshold": 120,
		},
		"livenessProbe": map[string]any{
			"httpGet":          map[string]any{"path": "/livez", "port": "http"},
			"periodSeconds":    10,
			"failureThreshold": 3,
		},
		"readinessProbe": map[string]any{
			"httpGet":          map[string]any{"path": "/readyz", "port": "http"},
			"periodSeconds":    2,
			"failureThreshold": 3,
		},
		"volumeMounts": volumeMounts,
	}

	selectorLabels := map[string]string{
		"rhiza.mrchypark.dev/cluster-uid": ref.UID,
		"rhiza.mrchypark.dev/generation":  "0",
	}
	podLabels := map[string]string{
		"rhiza.mrchypark.dev/cluster-uid": ref.UID,
		"rhiza.mrchypark.dev/generation":  "0",
		"app.kubernetes.io/name":          "goauthy",
		"app.kubernetes.io/component":     "object-store-client",
	}

	return map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]any{
			"name":      depName,
			"namespace": ref.Namespace,
			"labels":    podLabels,
			"ownerReferences": []map[string]any{
				{
					"apiVersion": operator.V1Alpha2APIVersion,
					"kind":       "RhizaCluster",
					"name":       ref.Name,
					"uid":        ref.UID,
					"controller": true,
				},
			},
		},
		"spec": map[string]any{
			"replicas": spec.VoterCount,
			"strategy": map[string]any{
				"type": "RollingUpdate",
				"rollingUpdate": map[string]any{
					"maxSurge":       1,
					"maxUnavailable": 0,
				},
			},
			"selector": map[string]any{"matchLabels": selectorLabels},
			"template": map[string]any{
				"metadata": map[string]any{"labels": podLabels},
				"spec": map[string]any{
					"serviceAccountName":            operator.V1Alpha2ManagedHostServiceAccount,
					"automountServiceAccountToken":  true,
					"terminationGracePeriodSeconds": 75,
					"securityContext":               operator.V1Alpha2ManagedPodSecurity(),
					"topologySpreadConstraints":     operator.V1Alpha2ManagedTopology(ref.UID),
					"initContainers":                initContainers,
					"containers":                    []map[string]any{mainContainer},
					"volumes":                       volumes,
				},
			},
		},
	}, nil
}

func ensureGenesisDeployment(ctx context.Context, kube kubeClient, ref operator.V1Alpha2ClusterRef, depName string, desired map[string]any) (k8sObjectMeta, error) {
	base := "/apis/apps/v1/namespaces/" + url.PathEscape(ref.Namespace) + "/deployments"
	var created map[string]json.RawMessage
	err := kube.Post(ctx, base, desired, &created)
	if err != nil {
		var apiErr *operator.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict {
			return k8sObjectMeta{}, fmt.Errorf("create deployment %s/%s: %w", ref.Namespace, depName, err)
		}
	}
	return getGenesisDeploymentMeta(ctx, kube, ref, depName)
}

func getGenesisDeploymentMeta(ctx context.Context, kube kubeClient, ref operator.V1Alpha2ClusterRef, depName string) (k8sObjectMeta, error) {
	var dep struct {
		APIVersion string        `json:"apiVersion"`
		Kind       string        `json:"kind"`
		Metadata   k8sObjectMeta `json:"metadata"`
	}
	path := "/apis/apps/v1/namespaces/" + url.PathEscape(ref.Namespace) + "/deployments/" + url.PathEscape(depName)
	if err := kube.Get(ctx, path, &dep); err != nil {
		return k8sObjectMeta{}, fmt.Errorf("get deployment %s/%s: %w", ref.Namespace, depName, err)
	}
	if dep.APIVersion != "apps/v1" || dep.Kind != "Deployment" ||
		dep.Metadata.Name != depName || dep.Metadata.Namespace != ref.Namespace ||
		dep.Metadata.UID == "" || dep.Metadata.ResourceVersion == "" || dep.Metadata.DeletionTimestamp != nil ||
		!hasSingleControllerOwner(dep.Metadata.OwnerReferences, operator.V1Alpha2APIVersion, "RhizaCluster", ref.Name, ref.UID) ||
		dep.Metadata.Labels["rhiza.mrchypark.dev/cluster-uid"] != ref.UID ||
		dep.Metadata.Labels["rhiza.mrchypark.dev/generation"] != "0" {
		return k8sObjectMeta{}, fmt.Errorf("deployment %s/%s failed identity/owner/label verification", ref.Namespace, depName)
	}
	return dep.Metadata, nil
}

func pollBootstrapMembers(
	ctx context.Context,
	kube kubeClient,
	ref operator.V1Alpha2ClusterRef,
	depName, depUID string,
	peerPort, voterCount int,
	logger *slog.Logger,
) ([]operator.V1Alpha2BootstrapMember, error) {
	var lastErr error
	for {
		members, err := collectBootstrapMembers(ctx, kube, ref, depName, depUID, peerPort, voterCount)
		if err == nil {
			return members, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, fmt.Errorf("wait for %d bootstrap pods: %w (last error: %v)", voterCount, ctx.Err(), lastErr)
		}
		if logger != nil {
			logger.Info("waiting for bootstrap pods", "deployment", depName, "error", err)
		}
		if err := sleepContext(ctx, bootstrapPollInterval); err != nil {
			return nil, fmt.Errorf("wait for %d bootstrap pods: %w (last error: %v)", voterCount, err, lastErr)
		}
	}
}

type bootstrapPod struct {
	APIVersion string        `json:"apiVersion"`
	Kind       string        `json:"kind"`
	Metadata   k8sObjectMeta `json:"metadata"`
	Status     struct {
		Phase                 string `json:"phase"`
		PodIP                 string `json:"podIP"`
		InitContainerStatuses []struct {
			Name  string `json:"name"`
			State struct {
				Terminated *struct {
					ExitCode int    `json:"exitCode"`
					Message  string `json:"message"`
				} `json:"terminated"`
				Waiting json.RawMessage `json:"waiting"`
				Running json.RawMessage `json:"running"`
			} `json:"state"`
		} `json:"initContainerStatuses"`
		ContainerStatuses []struct {
			RestartCount int             `json:"restartCount"`
			Started      *bool           `json:"started"`
			LastState    json.RawMessage `json:"lastState"`
			State        struct {
				Running    json.RawMessage `json:"running"`
				Terminated json.RawMessage `json:"terminated"`
			} `json:"state"`
		} `json:"containerStatuses"`
	} `json:"status"`
}

// collectBootstrapMembers implements a non-profile-locked Pod collector:
// unlike operator.CollectV1Alpha2BootstrapMembers, it permits GoAuthy's Secret
// subPath mounts and Restricted container securityContext while preserving the
// Pod -> ReplicaSet -> Deployment -> RhizaCluster controller chain,
// rhiza-prepare-identity termination message validation, unstarted main gate,
// and PodIP/identity uniqueness invariants.
func collectBootstrapMembers(
	ctx context.Context,
	kube kubeClient,
	ref operator.V1Alpha2ClusterRef,
	depName, depUID string,
	peerPort, voterCount int,
) ([]operator.V1Alpha2BootstrapMember, error) {
	if peerPort < 1 || peerPort > 65535 || voterCount < 3 {
		return nil, errors.New("invalid peer port or voter count")
	}
	rsCache := make(map[string]bool)
	var pods []bootstrapPod
	listRV, token := "", ""
	seenTokens := make(map[string]bool)
	for pages := 0; ; pages++ {
		if pages >= 16 {
			return nil, errors.New("pod discovery exceeded bounded page budget")
		}
		q := url.Values{
			"labelSelector": {"rhiza.mrchypark.dev/cluster-uid=" + ref.UID},
			"limit":         {"128"},
		}
		if token != "" {
			q.Set("continue", token)
		}
		var page struct {
			APIVersion string `json:"apiVersion"`
			Kind       string `json:"kind"`
			Metadata   struct {
				ResourceVersion string `json:"resourceVersion"`
				Continue        string `json:"continue"`
			} `json:"metadata"`
			Items []bootstrapPod `json:"items"`
		}
		if err := kube.Get(ctx, "/api/v1/namespaces/"+url.PathEscape(ref.Namespace)+"/pods?"+q.Encode(), &page); err != nil {
			return nil, err
		}
		if page.APIVersion != "v1" || page.Kind != "PodList" || page.Metadata.ResourceVersion == "" || (listRV != "" && listRV != page.Metadata.ResourceVersion) || page.Items == nil {
			return nil, errors.New("invalid pod list response")
		}
		listRV = page.Metadata.ResourceVersion
		pods = append(pods, page.Items...)
		token = page.Metadata.Continue
		if token == "" {
			break
		}
		if seenTokens[token] {
			return nil, errors.New("repeated pod list continuation token")
		}
		seenTokens[token] = true
	}

	seenUID := make(map[string]bool)
	seenKey := make(map[quepaxa.PublicKey]bool)
	seenEndpoint := make(map[string]bool)
	members := make([]operator.V1Alpha2BootstrapMember, 0, voterCount)

	for _, p := range pods {
		if p.Metadata.Name == "" || p.Metadata.UID == "" || p.Metadata.Namespace != ref.Namespace || p.Metadata.ResourceVersion == "" {
			return nil, errors.New("pod missing metadata identity")
		}
		if p.Metadata.DeletionTimestamp != nil || p.Status.Phase == "Failed" || p.Status.Phase == "Succeeded" {
			continue
		}
		if seenUID[p.Metadata.UID] {
			return nil, fmt.Errorf("duplicate pod UID %q", p.Metadata.UID)
		}
		if p.APIVersion == "" && p.Kind == "" {
			var live bootstrapPod
			if err := kube.Get(ctx, "/api/v1/namespaces/"+url.PathEscape(ref.Namespace)+"/pods/"+url.PathEscape(p.Metadata.Name), &live); err != nil {
				return nil, err
			}
			if live.Metadata.UID != p.Metadata.UID || live.Metadata.ResourceVersion != p.Metadata.ResourceVersion || live.Metadata.Name != p.Metadata.Name || live.Metadata.Namespace != ref.Namespace || live.Metadata.DeletionTimestamp != nil {
				return nil, fmt.Errorf("pod %s changed after list", p.Metadata.Name)
			}
			p = live
		}
		if p.APIVersion != "v1" || p.Kind != "Pod" {
			return nil, fmt.Errorf("pod %s has invalid TypeMeta %s/%s", p.Metadata.Name, p.APIVersion, p.Kind)
		}
		if err := verifyPodOwnerChain(ctx, kube, ref, depName, depUID, p.Metadata.OwnerReferences, rsCache); err != nil {
			return nil, fmt.Errorf("pod %s owner verification: %w", p.Metadata.Name, err)
		}
		if len(p.Status.InitContainerStatuses) < 2 {
			return nil, fmt.Errorf("pod %s initContainerStatuses incomplete (%d)", p.Metadata.Name, len(p.Status.InitContainerStatuses))
		}
		prep := p.Status.InitContainerStatuses[0]
		if prep.Name != operator.V1Alpha2PrepareIdentityContainer || prep.State.Terminated == nil || prep.State.Terminated.ExitCode != 0 {
			return nil, fmt.Errorf("pod %s waiting for %s completion", p.Metadata.Name, operator.V1Alpha2PrepareIdentityContainer)
		}
		await := p.Status.InitContainerStatuses[1]
		if await.Name != operator.V1Alpha2AwaitBootstrapContainer || await.State.Terminated != nil || isNonNullJSON(await.State.Waiting) == isNonNullJSON(await.State.Running) {
			return nil, fmt.Errorf("pod %s %s not gated", p.Metadata.Name, operator.V1Alpha2AwaitBootstrapContainer)
		}
		for _, cs := range p.Status.ContainerStatuses {
			if cs.RestartCount != 0 || isNonNullJSON(cs.State.Running) || isNonNullJSON(cs.State.Terminated) || (cs.Started != nil && *cs.Started) || isNonEmptyObjectJSON(cs.LastState) {
				return nil, fmt.Errorf("pod %s main container already started", p.Metadata.Name)
			}
		}

		pubKey, err := operator.DecodeV1Alpha2BootstrapReport(prep.State.Terminated.Message)
		if err != nil {
			return nil, fmt.Errorf("pod %s invalid prepare-identity report: %w", p.Metadata.Name, err)
		}
		ip := net.ParseIP(p.Status.PodIP)
		if ip == nil || ip.IsUnspecified() {
			return nil, fmt.Errorf("pod %s missing valid PodIP", p.Metadata.Name)
		}
		endpoint := "quic://" + net.JoinHostPort(ip.String(), strconv.Itoa(peerPort))
		if seenKey[pubKey] || seenEndpoint[endpoint] {
			return nil, fmt.Errorf("pod %s duplicate identity or endpoint", p.Metadata.Name)
		}
		nodeID := managedNodeID(p.Metadata.UID)
		seenUID[p.Metadata.UID] = true
		seenKey[pubKey] = true
		seenEndpoint[endpoint] = true
		members = append(members, operator.V1Alpha2BootstrapMember{
			PodUID: p.Metadata.UID,
			Member: quepaxa.Member{
				ID:        nodeID,
				PeerURL:   endpoint,
				PublicKey: pubKey,
			},
		})
	}

	if len(members) != voterCount {
		return nil, fmt.Errorf("ready bootstrap pods=%d, want %d", len(members), voterCount)
	}
	sort.Slice(members, func(i, j int) bool {
		return string(members[i].Member.ID) < string(members[j].Member.ID)
	})
	return members, nil
}

func verifyPodOwnerChain(
	ctx context.Context,
	kube kubeClient,
	ref operator.V1Alpha2ClusterRef,
	depName, depUID string,
	owners []k8sOwnerRef,
	rsCache map[string]bool,
) error {
	var rsOwner *k8sOwnerRef
	for i := range owners {
		o := &owners[i]
		if o.Controller != nil && *o.Controller {
			if rsOwner != nil {
				return errors.New("ambiguous pod controller owner")
			}
			rsOwner = o
		}
	}
	if rsOwner == nil || rsOwner.APIVersion != "apps/v1" || rsOwner.Kind != "ReplicaSet" || rsOwner.Name == "" || rsOwner.UID == "" {
		return errors.New("missing ReplicaSet controller owner")
	}
	cacheKey := rsOwner.Name + "\x00" + rsOwner.UID
	if rsCache[cacheKey] {
		return nil
	}
	var rs struct {
		APIVersion string        `json:"apiVersion"`
		Kind       string        `json:"kind"`
		Metadata   k8sObjectMeta `json:"metadata"`
	}
	rsPath := "/apis/apps/v1/namespaces/" + url.PathEscape(ref.Namespace) + "/replicasets/" + url.PathEscape(rsOwner.Name)
	if err := kube.Get(ctx, rsPath, &rs); err != nil {
		return err
	}
	if rs.APIVersion != "apps/v1" || rs.Kind != "ReplicaSet" ||
		rs.Metadata.Name != rsOwner.Name || rs.Metadata.Namespace != ref.Namespace ||
		rs.Metadata.UID != rsOwner.UID || rs.Metadata.ResourceVersion == "" ||
		rs.Metadata.DeletionTimestamp != nil ||
		!hasSingleControllerOwner(rs.Metadata.OwnerReferences, "apps/v1", "Deployment", depName, depUID) {
		return fmt.Errorf("ReplicaSet %s failed Deployment owner verification", rsOwner.Name)
	}
	rsCache[cacheKey] = true
	return nil
}

func hasSingleControllerOwner(owners []k8sOwnerRef, apiVersion, kind, name, uid string) bool {
	count := 0
	for i := range owners {
		o := &owners[i]
		if o.Controller != nil && *o.Controller {
			count++
			if o.APIVersion != apiVersion || o.Kind != kind || o.Name != name || o.UID != uid {
				return false
			}
		}
	}
	return count == 1
}

func managedNodeID(podUID string) quepaxa.NodeID {
	sum := sha256.Sum256([]byte("rhiza-managed-node-v1\x00" + podUID))
	return quepaxa.NodeID(fmt.Sprintf("rhiza-n-%x", sum))
}

func isNonNullJSON(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null"
}

func isNonEmptyObjectJSON(raw json.RawMessage) bool {
	if !isNonNullJSON(raw) {
		return false
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return true
	}
	return len(m) > 0
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
