package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/ory/fosite"
)

// AuthenticateClientSecret verifies a service-bind credential through the same
// Fosite client authentication path used by the token endpoint. Only HTTP
// Basic is accepted here; form-body client authentication is not an LDAP bind.
func (s *Server) AuthenticateClientSecret(ctx context.Context, clientID, secret string) error {
	if s == nil || s.provider == nil || clientID == "" || secret == "" {
		return errors.New("invalid client credential")
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://ldap.invalid/oidc/token", nil)
	if err != nil {
		return err
	}
	r.SetBasicAuth(clientID, secret)
	authenticator, ok := s.provider.(interface {
		AuthenticateClient(context.Context, *http.Request, url.Values) (fosite.Client, error)
	})
	if !ok {
		return errors.New("client authentication is unavailable")
	}
	_, err = authenticator.AuthenticateClient(ctx, r, url.Values{})
	return err
}

// ClientGroupPrefix returns the managed client's group restriction. The bool
// reports whether the client exists and is enabled. The bootstrap and dynamic
// clients carry no restriction prefix.
func (s *Server) ClientGroupPrefix(ctx context.Context, clientID string) (string, bool, error) {
	if s == nil || s.store == nil || clientID == "" {
		return "", false, errors.New("invalid client")
	}
	client, err := s.store.GetClient(ctx, clientID)
	if err != nil {
		if errors.Is(err, fosite.ErrNotFound) {
			return "", false, nil
		}
		return "", false, err
	}
	if managed, ok := client.(*clients.Client); ok && managed.RestrictGroupPrefix != nil {
		return *managed.RestrictGroupPrefix, true, nil
	}
	return "", true, nil
}
