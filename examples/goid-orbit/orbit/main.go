// Command orbit runs the ORBIT example product with its own OIDC client,
// product sessions and persisted project tasks.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/mrchypark/goauthy/examples/goid-orbit/orbit/product"
)

func main() {
	if err := run(); err != nil {
		slog.Error("ORBIT stopped", "error", err)
		os.Exit(1)
	}
}

func run() error {
	var cfg orbit.Config
	var listen, secretFile, caFile, certFile, keyFile string
	flag.StringVar(&listen, "listen", "127.0.0.1:59337", "HTTP listen address")
	flag.StringVar(&cfg.Origin, "origin", "http://127.0.0.1:59337", "Public product origin")
	flag.StringVar(&cfg.Issuer, "issuer", "", "GoAuthy OIDC issuer")
	flag.StringVar(&cfg.ClientID, "client-id", "orbit", "Registered OIDC client ID")
	flag.StringVar(&secretFile, "client-secret-file", "", "Owner-only registered client secret file")
	flag.StringVar(&cfg.DataFile, "data-file", "./.orbit/data.json", "Persisted product task data file")
	flag.StringVar(&caFile, "ca-file", "", "Additional trusted OIDC issuer CA PEM file")
	flag.StringVar(&certFile, "tls-cert", "", "Optional HTTPS server certificate PEM file")
	flag.StringVar(&keyFile, "tls-key", "", "Optional HTTPS server private key PEM file")
	flag.Parse()
	if (certFile == "") != (keyFile == "") {
		return errors.New("tls-cert and tls-key must be configured together")
	}
	secret, err := readSecret(secretFile)
	if err != nil {
		return err
	}
	cfg.ClientSecret = secret
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return fmt.Errorf("read issuer CA: %w", err)
		}
		if !roots.AppendCertsFromPEM(pem) {
			return errors.New("issuer CA file contains no certificates")
		}
		transport.TLSClientConfig.RootCAs = roots
	}
	cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	handler, err := orbit.New(cfg)
	if err != nil {
		return err
	}
	server := &http.Server{Addr: listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	stopped := make(chan error, 1)
	go func() {
		if certFile != "" {
			stopped <- server.ListenAndServeTLS(certFile, keyFile)
		} else {
			stopped <- server.ListenAndServe()
		}
	}()
	slog.Info("ORBIT product started", "url", strings.TrimRight(cfg.Origin, "/")+"/app/projects")
	select {
	case err := <-stopped:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdown, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		return server.Shutdown(shutdown)
	}
}

func readSecret(path string) (string, error) {
	if path == "" {
		return "", errors.New("client-secret-file is required")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open client secret file: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 4096 {
		return "", errors.New("client secret file must be regular, owner-only, and at most 4096 bytes")
	}
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || len(data) > 4096 {
		return "", errors.New("cannot read bounded client secret file")
	}
	secret := strings.TrimSpace(string(data))
	if secret == "" {
		return "", errors.New("client secret file is empty")
	}
	return secret, nil
}
