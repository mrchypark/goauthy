package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/mrchypark/rhiza/pkg/operator"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := runCLI(ctx, os.Args[1:], os.Getenv, logger); err != nil {
		logger.Error("goauthy-managed-bootstrap failed", "error", err)
		os.Exit(1)
	}
}

func runCLI(ctx context.Context, args []string, getenv func(string) string, logger *slog.Logger) error {
	if len(args) > 0 && args[0] == "ensure-s3-bucket" {
		return runEnsureS3Bucket(ctx, args[1:], getenv, logger)
	}
	if len(args) > 0 && args[0] == "bootstrap" {
		args = args[1:]
	}
	if len(args) > 0 {
		return fmt.Errorf("unknown subcommand or argument %q (usage: goauthy-managed-bootstrap [bootstrap|ensure-s3-bucket])", args[0])
	}

	cfg, err := bootstrapConfigFromEnv(getenv)
	if err != nil {
		return err
	}
	kube, err := operator.NewInCluster(cfg.Namespace)
	if err != nil {
		return fmt.Errorf("create in-cluster kubernetes client: %w", err)
	}
	store := &operator.V1Alpha2StatusStore{Kube: kube}
	ensureBucket := func(stepCtx context.Context, profile operator.V1Alpha2RuntimeProfile) error {
		s3Cfg := s3ConfigFromProfile(profile)
		client, err := newMinioBucketClient(s3Cfg)
		if err != nil {
			return err
		}
		return ensureS3BucketWithRetry(stepCtx, client, s3Cfg, logger)
	}
	return runBootstrap(ctx, kube, store, ensureBucket, cfg, logger)
}

func envOrDefault(getenv func(string) string, key, def string) string {
	if getenv == nil {
		return def
	}
	if v := strings.TrimSpace(getenv(key)); v != "" {
		return v
	}
	return def
}
