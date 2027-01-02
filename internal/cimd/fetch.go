package cimd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/netsec"
)

const (
	maxDocumentBytes = 5 << 10
	minCacheLifetime = 10 * time.Minute
	maxCacheLifetime = time.Hour
	fetchTimeout     = 10 * time.Second
)

var (
	errUnsafeAddress = errors.New("client metadata address is not permitted")
	errFetch         = errors.New("client metadata fetch failed")
)

type lookupFunc func(context.Context, string) ([]netip.Addr, error)
type dialFunc func(context.Context, string, string) (net.Conn, error)

// Fetcher fetches one validated CIMD document. Rhiza storage owns the shared
// cache; its internal function fields are deterministic test seams.
type Fetcher struct {
	now    func() time.Time
	lookup lookupFunc
	dial   dialFunc
	roots  *x509.CertPool
	policy Policy
}

// Policy controls CIMD admission behavior. The zero value is strict:
// unsupported advertised grants and unlisted ephemeral resource indicators
// are rejected.
type Policy struct {
	IgnoreUnknownAuthFlows         bool
	DangerAllowUnvalidatedResource bool
	AllowLoopbackRedirects         bool
}

// NewFetcher constructs the production fetcher. It bypasses proxy environment
// variables and uses the host's root certificate store.
func NewFetcher() *Fetcher {
	return NewFetcherWithPolicy(Policy{})
}

// NewFetcherWithPolicy constructs a fetcher with an explicit CIMD policy.
// Unknown advertised grant values can only be ignored when the policy enables
// it. Response types and token authentication remain strict. The OAuth
// server applies the operator's resource and refresh limits separately.
func NewFetcherWithPolicy(policy Policy) *Fetcher {
	dialer := &net.Dialer{}
	return &Fetcher{
		now: time.Now,
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		dial:   dialer.DialContext,
		policy: policy,
	}
}

// Fetch returns a fully validated authorization-code client document (including
// its sanitized public JWKS when token_endpoint_auth_method is private_key_jwt)
// and its cache expiry. An expiry is always returned for a successful fetch.
func (f *Fetcher) Fetch(ctx context.Context, rawClientID string) (Metadata, time.Time, error) {
	if f == nil || f.now == nil || f.lookup == nil || f.dial == nil {
		return Metadata{}, time.Time{}, errFetch
	}
	target, err := parseTarget(rawClientID)
	if err != nil {
		return Metadata{}, time.Time{}, err
	}
	now := f.now().UTC()
	requestCtx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	body, expires, err := f.fetchJSON(requestCtx, target, maxDocumentBytes, now, false)
	if err != nil {
		return Metadata{}, time.Time{}, err
	}
	metadata, err := decodeMetadataWithPolicy(body, target, f.policy)
	if err != nil {
		return Metadata{}, time.Time{}, err
	}
	if metadata.TokenEndpointAuthMethod == "private_key_jwt" {
		jwksTarget, err := parseTarget(metadata.JWKSURI)
		if err != nil {
			return Metadata{}, time.Time{}, errInvalidMetadata
		}
		jwksBody, jwksExpires, err := f.fetchJSON(requestCtx, jwksTarget, maxJWKSBytes, now, true)
		if err != nil {
			return Metadata{}, time.Time{}, err
		}
		_, canonicalJWKS, err := ParsePublicJWKS(jwksBody, metadata.TokenEndpointAuthSigningAlg)
		if err != nil {
			return Metadata{}, time.Time{}, err
		}
		metadata.JWKSJSON = canonicalJWKS
		metadata.JWKSURI = ""
		if jwksExpires.Before(expires) {
			expires = jwksExpires
		}
	}
	return copyMetadata(metadata), expires, nil
}

func (f *Fetcher) fetchJSON(ctx context.Context, target target, maxBytes int64, now time.Time, allowRevalidateCache bool) ([]byte, time.Time, error) {
	address, err := f.resolve(ctx, target)
	if err != nil {
		return nil, time.Time{}, err
	}
	transport := f.transport(target, address)
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.raw, nil)
	if err != nil {
		return nil, time.Time{}, errFetch
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, time.Time{}, errFetch
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !jsonContentType(resp.Header.Get("Content-Type")) || resp.ContentLength > maxBytes {
		return nil, time.Time{}, errFetch
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil || int64(len(body)) > maxBytes {
		return nil, time.Time{}, errFetch
	}
	expires, err := cacheExpiryWithPolicy(resp.Header, now, allowRevalidateCache)
	if err != nil {
		return nil, time.Time{}, err
	}
	return body, expires, nil
}

func copyMetadata(value Metadata) Metadata {
	value.RedirectURIs = append([]string(nil), value.RedirectURIs...)
	value.Scopes = append([]string(nil), value.Scopes...)
	value.GrantTypes = append([]string(nil), value.GrantTypes...)
	value.AllowedResources = cloneStringSlice(value.AllowedResources)
	return value
}

func (f *Fetcher) resolve(ctx context.Context, target target) (netip.Addr, error) {
	if literal, err := netip.ParseAddr(target.host); err == nil {
		if !safeAddress(literal) {
			return netip.Addr{}, errUnsafeAddress
		}
		return literal, nil
	}
	addresses, err := f.lookup(ctx, target.host)
	if err != nil || len(addresses) == 0 {
		return netip.Addr{}, errFetch
	}
	for i, address := range addresses {
		address = address.Unmap()
		if !safeAddress(address) {
			return netip.Addr{}, errUnsafeAddress
		}
		addresses[i] = address
	}
	return addresses[0], nil
}

func (f *Fetcher) transport(target target, address netip.Addr) *http.Transport {
	port := target.port
	if port == "" {
		port = "443"
	}
	pinned := net.JoinHostPort(address.String(), port)
	return &http.Transport{
		Proxy:                  nil,
		DialContext:            func(ctx context.Context, _, _ string) (net.Conn, error) { return f.dial(ctx, "tcp", pinned) },
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, ServerName: target.host, RootCAs: f.roots},
		TLSHandshakeTimeout:    fetchTimeout,
		ResponseHeaderTimeout:  fetchTimeout,
		MaxResponseHeaderBytes: 8 << 10,
		DisableCompression:     true,
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      false,
	}
}

func jsonContentType(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	return err == nil && (mediaType == "application/json" || (strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+json")))
}

func cacheExpiry(header http.Header, now time.Time) (time.Time, error) {
	return cacheExpiryWithPolicy(header, now, false)
}

func cacheExpiryWithPolicy(header http.Header, now time.Time, allowRevalidate bool) (time.Time, error) {
	lifetime := minCacheLifetime
	shared := false
	clampMin := false
	cacheControl := header.Values("Cache-Control")
	for _, value := range cacheControl {
		for _, directive := range strings.Split(value, ",") {
			name, parameter, hasParameter := strings.Cut(strings.TrimSpace(directive), "=")
			name = strings.ToLower(strings.TrimSpace(name))
			switch name {
			case "no-store":
				return time.Time{}, errFetch
			case "no-cache", "private":
				if !allowRevalidate {
					return time.Time{}, errFetch
				}
				clampMin = true
			case "max-age", "s-maxage":
				if !hasParameter {
					return time.Time{}, errFetch
				}
				seconds, err := strconv.ParseInt(strings.Trim(strings.TrimSpace(parameter), "\""), 10, 64)
				if err != nil || seconds < 0 {
					return time.Time{}, errFetch
				}
				// Rhiza is a shared cache. RFC 9111 gives s-maxage precedence.
				if name == "s-maxage" {
					if shared {
						return time.Time{}, errFetch
					}
					shared = true
				} else if shared {
					continue
				}
				lifetime = secondsDuration(seconds)
			}
		}
	}
	if clampMin {
		lifetime = minCacheLifetime
		shared = false
	}
	if !shared && lifetime < minCacheLifetime {
		lifetime = minCacheLifetime
	}
	if lifetime > maxCacheLifetime {
		lifetime = maxCacheLifetime
	}
	if age := header.Get("Age"); age != "" {
		seconds, err := strconv.ParseInt(strings.TrimSpace(age), 10, 64)
		if err != nil || seconds < 0 {
			return time.Time{}, errFetch
		}
		ageDuration := secondsDuration(seconds)
		if ageDuration >= lifetime {
			return now, nil
		}
		lifetime -= ageDuration
	}
	return now.Add(lifetime), nil
}

func secondsDuration(seconds int64) time.Duration {
	if seconds >= int64(maxCacheLifetime/time.Second) {
		return maxCacheLifetime
	}
	return time.Duration(seconds) * time.Second
}

func safeAddress(address netip.Addr) bool {
	if address.Is4In6() {
		return false
	}
	return netsec.AllowedAddr(address, false)
}
