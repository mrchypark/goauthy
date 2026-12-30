package saas

import (
	"context"
	"errors"
	"time"
)

// DeliverManagedCredential performs at most one attempt for an observed
// credential version. Only a ready, expiring token can initiate an exchange.
// The delivery path rechecks the complete grant and authorization afterwards.
func (s *CredentialStore) DeliverManagedCredential(ctx context.Context, providers *ProviderStore, owner, consumer, id, resource string, authority func() (string, []any)) (any, error) {
	g, auth, aa, err := s.loadUseGrant(ctx, owner, consumer, id, resource, "credential_delivery", authority)
	if err != nil {
		return nil, err
	}
	if !g.AllowRefresh || g.ConnectorDigest != "" || providers == nil {
		return s.deliverLoaded(ctx, g, auth, aa, authority)
	}
	provider, err := providers.Get(ctx, g.ProviderID, authority)
	if err != nil || !provider.Enabled || provider.Revision != g.ProviderRevision {
		return nil, ErrUseGrantNotFound
	}
	if window, ok := provider.OAuth2.onDemand(); ok {
		if err = s.ensureCurrentOAuth2(ctx, providers, g, window, provider.OAuth2.reusableRefreshToken(), authority); err != nil {
			return nil, err
		}
	}
	auth, aa, err = authorityGuard(authority)
	if err != nil {
		return nil, err
	}
	return s.deliverLoaded(ctx, g, auth, aa, authority)
}

func (s *CredentialStore) ensureCurrentOAuth2(ctx context.Context, p *ProviderStore, g UseGrant, window int64, reusable bool, authority func() (string, []any)) error {
	ctx, cancel := context.WithTimeout(ctx, refreshExchangeTimeout+5*time.Second)
	defer cancel()
	var observed int64
	reclaimed := false
	for delay := 40 * time.Millisecond; ; {
		// A refreshing row remains readable as metadata. Only the claim winner
		// can use the refresh token, even if a different pod handled this request.
		status, err := s.OAuth2Status(ctx, g.Owner, g.CollectionID, g.ConnectionID, authority)
		if err != nil {
			return err
		}
		switch status.State {
		case "ready":
			unexpired := status.TokenExpiresAt == 0 || status.TokenExpiresAt > s.now()
			if observed != 0 {
				if status.Version > observed {
					return nil
				}
				if !reusable {
					return ErrUseGrantConflict
				}
				// On reusable providers, a transient backoff release or expired
				// lease returns to ready at the same version. If the existing
				// access token is still unexpired, deliver it immediately.
				if unexpired {
					return nil
				}
				if reclaimed || !status.RefreshAvailable {
					return ErrUseGrantConflict
				}
				reclaimed = true
			} else {
				if status.TokenExpiresAt == 0 || status.TokenExpiresAt > s.now()+window || !status.RefreshAvailable {
					return nil
				}
				if reusable && unexpired && status.refreshRetryAfter > s.now() {
					return nil
				}
			}
			observed = status.Version
			_, err = s.RefreshOAuth2UseGrant(ctx, p, g.Owner, g.ConsumerClientID, g.ID, g.Resource, observed, authority)
			if err == nil {
				return nil
			}
			if reusable && unexpired && errors.Is(err, ErrOAuth2Exchange) && !errors.Is(err, ErrOAuth2Permanent) {
				return nil
			}
			if !errors.Is(err, ErrCredentialConflict) && !errors.Is(err, ErrCredentialNotFound) && !errors.Is(err, ErrUseGrantConflict) && !errors.Is(err, ErrUseGrantNotFound) {
				return err
			}
		case "refreshing":
			observed = status.Version
		default:
			return ErrUseGrantNotFound
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		delay = min(delay*2, 500*time.Millisecond)
	}
}
