package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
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
	return fmt.Errorf("usage: goauthy-managed-bootstrap ensure-s3-bucket")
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
