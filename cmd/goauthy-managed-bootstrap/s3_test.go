package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
)

type fakeBucketClient struct {
	exists       bool
	existsErrs   []error
	makeErr      error
	existsCalls  int
	makeCalls    int
	lastBucket   string
	lastMakeOpts minio.MakeBucketOptions
}

func (f *fakeBucketClient) BucketExists(_ context.Context, bucketName string) (bool, error) {
	f.existsCalls++
	f.lastBucket = bucketName
	if len(f.existsErrs) > 0 {
		err := f.existsErrs[0]
		f.existsErrs = f.existsErrs[1:]
		if err != nil {
			return false, err
		}
	}
	return f.exists, nil
}

func (f *fakeBucketClient) MakeBucket(_ context.Context, bucketName string, opts minio.MakeBucketOptions) error {
	f.makeCalls++
	f.lastBucket = bucketName
	f.lastMakeOpts = opts
	if f.makeErr != nil {
		return f.makeErr
	}
	f.exists = true
	return nil
}

func TestNormalizeS3Endpoint(t *testing.T) {
	cases := []struct {
		name         string
		raw          string
		insecure     bool
		wantEndpoint string
		wantInsecure bool
		wantErr      bool
	}{
		{name: "host port", raw: "versity.goauthy.svc.cluster.local:9000", insecure: true, wantEndpoint: "versity.goauthy.svc.cluster.local:9000", wantInsecure: true},
		{name: "http url", raw: "http://versity:9000", insecure: false, wantEndpoint: "versity:9000", wantInsecure: true},
		{name: "https url", raw: "https://s3.example.test:443", insecure: true, wantEndpoint: "s3.example.test:443", wantInsecure: false},
		{name: "empty", raw: "  ", insecure: true, wantErr: true},
		{name: "bad scheme", raw: "ftp://versity:9000", insecure: true, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ep, ins, err := normalizeS3Endpoint(tc.raw, tc.insecure)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q", tc.raw)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if ep != tc.wantEndpoint || ins != tc.wantInsecure {
				t.Fatalf("got (%q, %v), want (%q, %v)", ep, ins, tc.wantEndpoint, tc.wantInsecure)
			}
		})
	}
}

func TestEnsureS3BucketOnce(t *testing.T) {
	cfg := S3Config{
		Endpoint:  "versity:9000",
		Bucket:    "rhiza",
		Region:    "us-east-1",
		AccessKey: "user",
		SecretKey: "pass",
		Insecure:  true,
	}

	t.Run("creates missing bucket", func(t *testing.T) {
		client := &fakeBucketClient{}
		if err := ensureS3BucketOnce(context.Background(), client, cfg); err != nil {
			t.Fatalf("ensureS3BucketOnce: %v", err)
		}
		if client.existsCalls != 1 || client.makeCalls != 1 || client.lastBucket != "rhiza" || client.lastMakeOpts.Region != "us-east-1" {
			t.Fatalf("unexpected calls: %+v", client)
		}
	})

	t.Run("idempotent when bucket exists", func(t *testing.T) {
		client := &fakeBucketClient{exists: true}
		if err := ensureS3BucketOnce(context.Background(), client, cfg); err != nil {
			t.Fatalf("ensureS3BucketOnce: %v", err)
		}
		if client.existsCalls != 1 || client.makeCalls != 0 {
			t.Fatalf("unexpected calls: %+v", client)
		}
	})

	t.Run("idempotent on BucketAlreadyOwnedByYou", func(t *testing.T) {
		client := &fakeBucketClient{
			makeErr: minio.ErrorResponse{
				StatusCode: http.StatusConflict,
				Code:       "BucketAlreadyOwnedByYou",
			},
		}
		if err := ensureS3BucketOnce(context.Background(), client, cfg); err != nil {
			t.Fatalf("ensureS3BucketOnce: %v", err)
		}
	})

	t.Run("propagates check error", func(t *testing.T) {
		client := &fakeBucketClient{existsErrs: []error{errors.New("dial refused")}}
		if err := ensureS3BucketOnce(context.Background(), client, cfg); err == nil {
			t.Fatal("expected error")
		}
	})
}

func TestEnsureS3BucketWithRetryDeadline(t *testing.T) {
	cfg := S3Config{
		Endpoint:  "versity:9000",
		Bucket:    "rhiza",
		Region:    "us-east-1",
		AccessKey: "user",
		SecretKey: "pass",
		Insecure:  true,
	}
	client := &fakeBucketClient{existsErrs: []error{errors.New("temporary"), errors.New("temporary")}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := ensureS3BucketWithRetry(ctx, client, cfg, nil); err == nil {
		t.Fatal("expected timeout error")
	}
}

func TestParseS3FlagsFromEnvAndProfile(t *testing.T) {
	env := map[string]string{
		"VERSITY_ROOT_USER":     "goauthy-e2e",
		"VERSITY_ROOT_PASSWORD": "goauthy-e2e-versity-password",
	}
	cfg, err := parseS3Flags(nil, func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("parseS3Flags: %v", err)
	}
	if cfg.Endpoint != defaultS3Endpoint || cfg.Bucket != "rhiza" || !cfg.Insecure {
		t.Fatalf("unexpected default cfg: %+v", cfg)
	}

	profileDir := t.TempDir()
	profilePath := filepath.Join(profileDir, "runtime.json")
	profileJSON := `{
		"ApplicationProtocol": "rhiza-managed-request-append-only/v1",
		"EvidenceFormat": "rhiza-managed-request-append-only/v1",
		"InitImage": "goauthy:e2e",
		"PeerPort": 8444,
		"ProfileSecretName": "runtime",
		"Storage": {
			"enable_reconfiguration": true,
			"admin_token": "adm",
			"objstore_provider": "s3",
			"objstore_endpoint": "versity.goauthy.svc.cluster.local:9000",
			"objstore_insecure": true,
			"objstore_bucket": "rhiza",
			"objstore_prefix": "goauthy-managed",
			"objstore_region": "us-east-1",
			"objstore_access_key": "ak",
			"objstore_secret_key": "sk",
			"objstore_durability": "before-ack"
		}
	}`
	if err := os.WriteFile(profilePath, []byte(profileJSON), 0600); err != nil {
		t.Fatal(err)
	}
	cfgFromProfile, err := parseS3Flags([]string{"--runtime-profile", profilePath}, func(string) string { return "" })
	if err != nil {
		t.Fatalf("parseS3Flags(--runtime-profile): %v", err)
	}
	if cfgFromProfile.AccessKey != "ak" || cfgFromProfile.SecretKey != "sk" || cfgFromProfile.Bucket != "rhiza" {
		t.Fatalf("unexpected cfgFromProfile: %+v", cfgFromProfile)
	}
}
