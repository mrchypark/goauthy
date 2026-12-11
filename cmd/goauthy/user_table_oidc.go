package main

import (
	"context"

	"github.com/mrchypark/goauthy/internal/branding"
	"github.com/mrchypark/goauthy/internal/logincollection"
	"github.com/mrchypark/goauthy/internal/upstreamprovider"
)

type userTableOIDCProviderSource struct {
	registry *upstreamprovider.RegistryStore
	logos    *branding.ProviderLogoStore
	runtime  *upstreamRuntime
	issuer   string
}

func (s *userTableOIDCProviderSource) ListProviders(ctx context.Context) ([]logincollection.ProviderInfo, error) {
	providers, err := loginProviderCatalog(ctx, s.registry, s.logos, s.runtime, s.issuer)
	if err != nil {
		return nil, err
	}
	out := make([]logincollection.ProviderInfo, 0, len(providers))
	for _, provider := range providers {
		out = append(out, logincollection.ProviderInfo{ID: provider.ID, Name: provider.Name, LogoURL: provider.LogoURL})
	}
	return out, nil
}

func (s *userTableOIDCProviderSource) ResolveProvider(ctx context.Context, id string) (logincollection.OIDCProviderConfig, error) {
	providers, err := s.ListProviders(ctx)
	if err != nil {
		return logincollection.OIDCProviderConfig{}, err
	}
	var info logincollection.ProviderInfo
	found := false
	for _, provider := range providers {
		if provider.ID == id {
			info, found = provider, true
			break
		}
	}
	if !found {
		return logincollection.OIDCProviderConfig{}, upstreamprovider.ErrProviderNotFound
	}
	if s.runtime != nil {
		if cfg, ok := s.runtime.configs[id]; ok {
			return logincollection.OIDCProviderConfig{Info: info, Config: cfg, Secret: s.runtime.secrets[id]}, nil
		}
	}
	cfg, secret, err := s.registry.RuntimeConfig(ctx, id)
	if err != nil {
		return logincollection.OIDCProviderConfig{}, err
	}
	value := ""
	if secret != nil {
		value = *secret
	}
	return logincollection.OIDCProviderConfig{Info: info, Config: cfg, Secret: value}, nil
}
