package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/identity"
	"github.com/mrchypark/goauthy/internal/ldapdir"
	"github.com/mrchypark/goauthy/internal/oauth"
	"github.com/mrchypark/goauthy/internal/pamids"
	"github.com/mrchypark/goauthy/internal/rbac"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/vjeantet/ldapserver"
	"golang.org/x/net/netutil"
)

type ldapConfig struct {
	listen     string
	baseDN     string
	plaintext  bool
	certFile   string
	keyFile    string
	maxResults int
	maxConns   int
}

func ldapConfigFromEnv(getenv func(string) string) (*ldapConfig, error) {
	enabled, err := strconv.ParseBool(envValue(getenv, "GOAUTHY_LDAP_ENABLED", "false"))
	if err != nil {
		return nil, errors.New("GOAUTHY_LDAP_ENABLED must be a boolean")
	}
	if !enabled {
		return nil, nil
	}
	cfg := &ldapConfig{
		listen:     envValue(getenv, "GOAUTHY_LDAP_LISTEN", ":636"),
		baseDN:     envValue(getenv, "GOAUTHY_LDAP_BASE_DN", "dc=goauthy,dc=local"),
		certFile:   getenv("GOAUTHY_LDAP_TLS_CERT_FILE"),
		keyFile:    getenv("GOAUTHY_LDAP_TLS_KEY_FILE"),
		maxResults: 200,
		maxConns:   64,
	}
	if strings.TrimSpace(cfg.listen) == "" {
		return nil, errors.New("GOAUTHY_LDAP_LISTEN is required")
	}
	if cfg.plaintext, err = strconv.ParseBool(envValue(getenv, "GOAUTHY_LDAP_PLAINTEXT", "false")); err != nil {
		return nil, errors.New("GOAUTHY_LDAP_PLAINTEXT must be a boolean")
	}
	if !cfg.plaintext && (cfg.certFile == "" || cfg.keyFile == "") {
		return nil, errors.New("GOAUTHY_LDAP_TLS_CERT_FILE and GOAUTHY_LDAP_TLS_KEY_FILE are required unless plaintext is enabled")
	}
	if raw := strings.TrimSpace(getenv("GOAUTHY_LDAP_MAX_RESULTS")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 1000 {
			return nil, errors.New("GOAUTHY_LDAP_MAX_RESULTS must be between 1 and 1000")
		}
		cfg.maxResults = parsed
	}
	if raw := strings.TrimSpace(getenv("GOAUTHY_LDAP_MAX_CONNECTIONS")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 1024 {
			return nil, errors.New("GOAUTHY_LDAP_MAX_CONNECTIONS must be between 1 and 1024")
		}
		cfg.maxConns = parsed
	}
	return cfg, nil
}

type ldapCloser struct {
	server *ldapserver.Server
	ln     net.Listener
}

func (c *ldapCloser) Close() error {
	if c == nil {
		return nil
	}
	c.server.Stop()
	return c.ln.Close()
}

func startLDAP(ctx context.Context, cfg *ldapConfig, identityStore *identity.Store, rbacStore *rbac.Store, oauthServer *oauth.Server, db storage.Database) (io.Closer, error) {
	directory, err := ldapdir.New(ldapdir.Config{BaseDN: cfg.baseDN, MaxResults: cfg.maxResults}, identityStore, rbacStore, oauthServer, pamids.New(db))
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return nil, fmt.Errorf("listen for LDAP: %w", err)
	}
	srv := ldapserver.NewServer()
	srv.Handler = directory.Handler()
	srv.ReadTimeout = 30 * time.Second
	srv.WriteTimeout = 30 * time.Second
	srv.MaxMessageSize = 1 << 20
	limited := netutil.LimitListener(ln, cfg.maxConns)
	closer := &ldapCloser{server: srv, ln: limited}
	go func() {
		<-ctx.Done()
		_ = closer.Close()
	}()
	if cfg.plaintext {
		go func() { _ = srv.Serve(limited) }()
		return closer, nil
	}
	certificate, err := tls.LoadX509KeyPair(cfg.certFile, cfg.keyFile)
	if err != nil {
		_ = closer.Close()
		return nil, fmt.Errorf("load LDAP TLS certificate: %w", err)
	}
	srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
	go func() { _ = srv.ServeTLS(limited) }()
	return closer, nil
}
