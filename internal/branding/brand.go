package branding

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

const GlobalBrandID = "goauthy"

// Brand contains display-only values for the central account and admin shells.
type Brand struct {
	Name, LogoURL, LogoDarkURL, FaviconURL, ThemeURL string
}

// ResolveOptional evaluates an optional brand resolver and guarantees a non-empty Name.
func ResolveOptional(ctx context.Context, resolve func(context.Context) (Brand, error)) Brand {
	brand := Brand{Name: "GoAuthy"}
	if resolve != nil {
		if resolved, err := resolve(ctx); err == nil {
			if strings.TrimSpace(resolved.Name) == "" {
				resolved.Name = "GoAuthy"
			}
			return resolved
		}
	}
	return brand
}

func (s *ThemeStore) Brand(ctx context.Context, logos *ClientLogoStore, clientID string) (Brand, error) {
	var (
		global    Theme
		globalErr error
		effective Theme
		effErr    error
		meta      brandAssetTimestamps
		metaErr   error
		wg        sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		global, globalErr = s.GetGlobal(ctx)
	}()
	go func() {
		defer wg.Done()
		meta, metaErr = logos.brandAssetMetadata(ctx, clientID)
	}()
	if clientID != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			effective, effErr = s.GetFallback(ctx, clientID)
		}()
	}
	wg.Wait()
	if globalErr != nil {
		return Brand{}, globalErr
	}
	if clientID == "" {
		effective = global
	} else if effErr != nil {
		return Brand{}, effErr
	}
	if metaErr != nil {
		return Brand{}, metaErr
	}
	return buildBrand(global, effective, clientID, meta), nil
}

// BrandWithTheme builds Brand reusing an already-loaded effective theme so
// callers like the theme editor avoid re-reading theme rows.
func (s *ThemeStore) BrandWithTheme(ctx context.Context, logos *ClientLogoStore, clientID string, effective Theme) (Brand, error) {
	var (
		global    Theme
		globalErr error
		meta      brandAssetTimestamps
		metaErr   error
		wg        sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		meta, metaErr = logos.brandAssetMetadata(ctx, clientID)
	}()
	if clientID == "" {
		global = effective
	} else {
		wg.Add(1)
		go func() {
			defer wg.Done()
			global, globalErr = s.GetGlobal(ctx)
		}()
	}
	wg.Wait()
	if globalErr != nil {
		return Brand{}, globalErr
	}
	if metaErr != nil {
		return Brand{}, metaErr
	}
	return buildBrand(global, effective, clientID, meta), nil
}

func buildBrand(global, effective Theme, clientID string, meta brandAssetTimestamps) Brand {
	name := global.BrandName
	if name == "" {
		name = "GoAuthy"
	}
	brand := Brand{
		Name:     name,
		ThemeURL: stylesheetURLFor(clientID, effective),
	}
	useGlobal := clientID == "" || !validClientID(clientID)
	if meta.hasLight {
		if useGlobal {
			brand.LogoURL = "/auth/v1/branding/logo?updated=" + strconv.FormatInt(meta.lightUpdated, 10)
		} else {
			brand.LogoURL = "/auth/v1/clients/" + url.PathEscape(clientID) + "/logo?updated=" + strconv.FormatInt(meta.lightUpdated, 10)
		}
	}
	if meta.hasDark {
		if useGlobal {
			brand.LogoDarkURL = "/auth/v1/branding/logo?variant=dark&updated=" + strconv.FormatInt(meta.darkUpdated, 10)
		} else {
			brand.LogoDarkURL = "/auth/v1/clients/" + url.PathEscape(clientID) + "/logo?variant=dark&updated=" + strconv.FormatInt(meta.darkUpdated, 10)
		}
	}
	if meta.hasFavicon {
		if useGlobal {
			brand.FaviconURL = "/auth/v1/branding/favicon?updated=" + strconv.FormatInt(meta.faviconUpdated, 10)
		} else {
			brand.FaviconURL = "/auth/v1/clients/" + url.PathEscape(clientID) + "/favicon?updated=" + strconv.FormatInt(meta.faviconUpdated, 10)
		}
	}
	return brand
}
