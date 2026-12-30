package saas

import (
	"context"
	"errors"
	"strings"
	"time"
)

const refreshExchangeTimeout = 20 * time.Second

var (
	ErrRefreshUncertain = errors.New("saas refresh outcome uncertain; reconnect required")
	errRefreshUncertain = ErrRefreshUncertain
)

// refreshCredential never retries the external operation. exchange is a trusted
// provider adapter, not a callback or destination supplied by an API caller.
// Only the new binding is returned, after persistence and current-authority checks.
func (s *CredentialStore) refreshCredential(ctx context.Context, b credentialBinding, authority func() (string, []any), exchange func(context.Context, credential) (credential, error)) (credentialBinding, error) {
	return s.refreshCredentialWithOptions(ctx, b, authority, false, exchange)
}

func (s *CredentialStore) refreshCredentialWithOptions(ctx context.Context, b credentialBinding, authority func() (string, []any), reusable bool, exchange func(context.Context, credential) (credential, error)) (credentialBinding, error) {
	if ctx == nil || exchange == nil {
		return credentialBinding{}, errCredential
	}
	if err := ctx.Err(); err != nil {
		return credentialBinding{}, err
	}
	current, err := s.loadForRefresh(ctx, b, authority, reusable)
	if err != nil {
		return credentialBinding{}, err
	}
	if strings.TrimSpace(current.AccountID) == "" || current.RefreshToken == "" {
		return credentialBinding{}, ErrCredentialNotFound
	}
	if current.RefreshExpiresAtUnixMS != 0 && current.RefreshExpiresAtUnixMS <= s.now() {
		return credentialBinding{}, ErrCredentialNotFound
	}
	claim, err := s.claimRefresh(ctx, b, authority, reusable)
	if err != nil {
		return credentialBinding{}, err
	}
	// Bound combined upstream Refresh + Identity HTTP work to <=20s so
	// CompleteRefresh has Raft commit headroom inside the 30s claim lease.
	exchangeCtx, cancelExchange := context.WithTimeout(ctx, refreshExchangeTimeout)
	updated, exchangeErr := exchange(exchangeCtx, current)
	cancelExchange()
	if exchangeErr == nil {
		exchangeErr = s.CompleteRefresh(ctx, b, claim, updated, authority)
	}
	if exchangeErr != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if reusable {
			if errors.Is(exchangeErr, ErrOAuth2Permanent) {
				_ = s.MarkRefreshRevoked(cleanup, b, claim)
				return credentialBinding{}, ErrOAuth2Permanent
			}
			if !errors.Is(exchangeErr, errRefreshUncertain) {
				_ = s.ReleaseRefreshWithBackoff(cleanup, b, claim)
				return credentialBinding{}, ErrOAuth2Exchange
			}
		}
		// Rotating refresh tokens cannot erase a possibly consumed token. Persist an
		// uncertainty marker with a bounded cleanup context; a failed marker leaves
		// the durable claim in refreshing, which also forbids another exchange.
		_ = s.MarkRefreshUncertain(cleanup, b, claim)
		// Provider errors can contain token-bearing response bodies. Never return
		// them to the caller. A commit error is not proof that the commit failed.
		return credentialBinding{}, errRefreshUncertain
	}
	b.TokenVersion++
	return b, nil
}
