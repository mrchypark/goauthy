package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/mrchypark/rhiza/pkg/operator"
)

const (
	defaultS3Endpoint = "versity.goauthy.svc.cluster.local:9000"
	defaultS3Bucket   = "rhiza"
	defaultS3Region   = "us-east-1"
	defaultS3Timeout  = 3 * time.Minute
	s3RetryInterval   = 2 * time.Second
)

// S3Config configures idempotent S3 bucket provisioning.
type S3Config struct {
	Endpoint  string
	Bucket    string
	Region    string
	AccessKey string
	SecretKey string
	Insecure  bool
	Timeout   time.Duration
}

type bucketClient interface {
	BucketExists(ctx context.Context, bucketName string) (bool, error)
	MakeBucket(ctx context.Context, bucketName string, opts minio.MakeBucketOptions) error
}

func runEnsureS3Bucket(ctx context.Context, args []string, getenv func(string) string, logger *slog.Logger) error {
	cfg, err := parseS3Flags(args, getenv)
	if err != nil {
		return err
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultS3Timeout
	}
	runCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()

	client, err := newMinioBucketClient(cfg)
	if err != nil {
		return err
	}
	return ensureS3BucketWithRetry(runCtx, client, cfg, logger)
}

func parseS3Flags(args []string, getenv func(string) string) (S3Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	endpointDefault := envOrDefault(getenv, "RHIZA_S3_ENDPOINT", envOrDefault(getenv, "OBJSTORE_ENDPOINT", defaultS3Endpoint))
	bucketDefault := envOrDefault(getenv, "RHIZA_S3_BUCKET", envOrDefault(getenv, "OBJSTORE_BUCKET", defaultS3Bucket))
	regionDefault := envOrDefault(getenv, "RHIZA_S3_REGION", envOrDefault(getenv, "OBJSTORE_REGION", defaultS3Region))
	accessDefault := envOrDefault(getenv, "VERSITY_ROOT_USER", getenv("OBJSTORE_ACCESS_KEY"))
	secretDefault := envOrDefault(getenv, "VERSITY_ROOT_PASSWORD", getenv("OBJSTORE_SECRET_KEY"))
	insecureDefault := true
	if raw := strings.TrimSpace(getenv("RHIZA_S3_INSECURE")); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			return S3Config{}, fmt.Errorf("parse RHIZA_S3_INSECURE: %w", err)
		}
		insecureDefault = parsed
	}

	fs := flag.NewFlagSet("ensure-s3-bucket", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	endpoint := fs.String("endpoint", endpointDefault, "S3 endpoint host[:port] or URL")
	bucket := fs.String("bucket", bucketDefault, "S3 bucket name")
	region := fs.String("region", regionDefault, "S3 region")
	accessKey := fs.String("access-key", accessDefault, "S3 access key")
	secretKey := fs.String("secret-key", secretDefault, "S3 secret key")
	insecure := fs.Bool("insecure", insecureDefault, "Use plain HTTP instead of TLS")
	profilePath := fs.String("runtime-profile", "", "Optional path to runtime.json profile")
	timeout := fs.Duration("timeout", defaultS3Timeout, "Maximum wait time to ensure bucket")
	if err := fs.Parse(args); err != nil {
		return S3Config{}, fmt.Errorf("parse ensure-s3-bucket flags: %w", err)
	}
	if fs.NArg() != 0 {
		return S3Config{}, fmt.Errorf("ensure-s3-bucket accepts no positional arguments")
	}

	if strings.TrimSpace(*profilePath) != "" {
		profile, err := loadRuntimeProfile(*profilePath)
		if err != nil {
			return S3Config{}, err
		}
		cfg := s3ConfigFromProfile(profile)
		cfg.Timeout = *timeout
		return cfg, nil
	}

	normEndpoint, inferredInsecure, err := normalizeS3Endpoint(*endpoint, *insecure)
	if err != nil {
		return S3Config{}, err
	}
	cfg := S3Config{
		Endpoint:  normEndpoint,
		Bucket:    strings.TrimSpace(*bucket),
		Region:    strings.TrimSpace(*region),
		AccessKey: *accessKey,
		SecretKey: *secretKey,
		Insecure:  inferredInsecure,
		Timeout:   *timeout,
	}
	if err := cfg.validate(); err != nil {
		return S3Config{}, err
	}
	return cfg, nil
}

func s3ConfigFromProfile(profile operator.V1Alpha2RuntimeProfile) S3Config {
	endpoint, insecure, err := normalizeS3Endpoint(profile.Storage.ObjStoreEndpoint, profile.Storage.ObjStoreInsecure)
	if err != nil {
		endpoint = strings.TrimSpace(profile.Storage.ObjStoreEndpoint)
		insecure = profile.Storage.ObjStoreInsecure
	}
	region := strings.TrimSpace(profile.Storage.ObjStoreRegion)
	if region == "" {
		region = defaultS3Region
	}
	return S3Config{
		Endpoint:  endpoint,
		Bucket:    strings.TrimSpace(profile.Storage.ObjStoreBucket),
		Region:    region,
		AccessKey: profile.Storage.ObjStoreAccessKey,
		SecretKey: profile.Storage.ObjStoreSecretKey,
		Insecure:  insecure,
		Timeout:   defaultS3Timeout,
	}
}

func normalizeS3Endpoint(raw string, insecure bool) (string, bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", insecure, errors.New("S3 endpoint is required")
	}
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Host == "" {
			return "", insecure, fmt.Errorf("invalid S3 endpoint %q", raw)
		}
		switch u.Scheme {
		case "http":
			insecure = true
		case "https":
			insecure = false
		default:
			return "", insecure, fmt.Errorf("unsupported S3 endpoint scheme %q", u.Scheme)
		}
		return u.Host, insecure, nil
	}
	return trimmed, insecure, nil
}

func (c S3Config) validate() error {
	if c.Endpoint == "" {
		return errors.New("S3 endpoint is required")
	}
	if c.Bucket == "" {
		return errors.New("S3 bucket is required")
	}
	if c.Region == "" {
		return errors.New("S3 region is required")
	}
	if c.AccessKey == "" || c.SecretKey == "" {
		return errors.New("S3 access key and secret key are required")
	}
	return nil
}

func newMinioBucketClient(cfg S3Config) (bucketClient, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return minio.New(cfg.Endpoint, &minio.Options{
		Creds:        credentials.NewStaticV4(cfg.AccessKey, cfg.SecretKey, ""),
		Secure:       !cfg.Insecure,
		Region:       cfg.Region,
		BucketLookup: minio.BucketLookupPath,
	})
}

func ensureS3BucketWithRetry(ctx context.Context, client bucketClient, cfg S3Config, logger *slog.Logger) error {
	if client == nil {
		return errors.New("S3 client is required")
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	var lastErr error
	for {
		err := ensureS3BucketOnce(ctx, client, cfg)
		if err == nil {
			if logger != nil {
				logger.Info("ensured S3 bucket", "bucket", cfg.Bucket, "endpoint", cfg.Endpoint)
			}
			return nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return fmt.Errorf("ensure S3 bucket %q at %s: %w (last error: %v)", cfg.Bucket, cfg.Endpoint, ctx.Err(), lastErr)
		}
		if logger != nil {
			logger.Warn("waiting for S3 bucket provisioning", "bucket", cfg.Bucket, "endpoint", cfg.Endpoint, "error", err)
		}
		timer := time.NewTimer(s3RetryInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("ensure S3 bucket %q at %s: %w (last error: %v)", cfg.Bucket, cfg.Endpoint, ctx.Err(), lastErr)
		case <-timer.C:
		}
	}
}

func ensureS3BucketOnce(ctx context.Context, client bucketClient, cfg S3Config) error {
	exists, err := client.BucketExists(ctx, cfg.Bucket)
	if err != nil {
		return fmt.Errorf("check bucket %q: %w", cfg.Bucket, err)
	}
	if exists {
		return nil
	}
	if err := client.MakeBucket(ctx, cfg.Bucket, minio.MakeBucketOptions{Region: cfg.Region}); err != nil {
		resp := minio.ToErrorResponse(err)
		if resp.Code == "BucketAlreadyOwnedByYou" || resp.Code == "BucketAlreadyExists" {
			return nil
		}
		return fmt.Errorf("create bucket %q: %w", cfg.Bucket, err)
	}
	return nil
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
