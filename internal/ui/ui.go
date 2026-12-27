// Package ui integrates Ely's embedded components with GoAuthy's issuer and theme.
package ui

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"path"
	"strings"
	"time"

	ely "github.com/mrchypark/elysdui/ui/gohtmx"
)

const AssetPath = "/auth/v1/ui/"

//go:embed brand.css
var brandCSS []byte

//go:embed device-verify.js
var deviceVerifyJS []byte

//go:embed provider-buttons.css providers/*.svg providers/*.png providers/*.woff2 providers/LICENSE-*.txt providers/sources.json
var providerAssets embed.FS

var providerArtwork = func() map[string]struct{ Name, File string } {
	body, err := providerAssets.ReadFile("providers/sources.json")
	if err != nil {
		panic(err)
	}
	var artwork map[string]struct{ Name, File string }
	if err := json.Unmarshal(body, &artwork); err != nil {
		panic(err)
	}
	return artwork
}()

//go:embed provider_buttons.html
var providerTemplates string

var stylesheets = []string{
	"app.css", "ely-controls.css", "ely-patterns.css", "brand.css", "provider-buttons.css",
}

var stylesheetVersions = computeStylesheetVersions()

func computeStylesheetVersions() map[string]string {
	versions := make(map[string]string, len(stylesheets))
	for _, name := range stylesheets {
		body, err := readAsset(name)
		if err != nil {
			continue
		}
		body = bytes.ReplaceAll(body, []byte("/assets/"), nil)
		versions[name] = fmt.Sprintf("%x", sha256.Sum256(body))[:12]
	}
	return versions
}

// NewTemplates loads the actual Ely components, a CSS-only goauthy-head, and the
// shared goauthy-brand header lockup. Pass Base="" to goauthy-brand when LogoURL
// is already issuer-prefixed; otherwise pass the issuer base path.
// Keep custom brand stylesheets after the head. Scripts remain page-owned.
func NewTemplates(name string) (*template.Template, error) {
	t, err := ely.NewTemplates()
	if err != nil {
		return nil, err
	}
	return t.New(name).Funcs(template.FuncMap{
		"uiStylesheets":        func() []string { return stylesheets },
		"uiAssetBase":          assetBase,
		"uiFaviconURL": func(prefix string) (string, error) {
			base, err := assetBase(prefix)
			if err != nil {
				return "", err
			}
			return strings.TrimSuffix(base, AssetPath) + "/favicon.ico", nil
		},
		"providerPresentation": providerPresentation,
		"providerInitial": func(name string) string {
			for _, r := range strings.TrimSpace(name) {
				return strings.ToUpper(string(r))
			}
			return "?"
		},
		"uiAssetQuery": func(name string) string {
			if v := stylesheetVersions[name]; v != "" {
				return "?v=" + v
			}
			return ""
		},
	}).Parse(`{{define "goauthy-head"}}{{$base := uiAssetBase .}}<link rel="icon" href="{{uiFaviconURL .}}">
{{range uiStylesheets}}<link rel="stylesheet" href="{{$base}}{{.}}{{uiAssetQuery .}}">
{{end}}{{end}}{{define "goauthy-brand"}}{{$name := "GoAuthy"}}{{if .Name}}{{$name = .Name}}{{end}}{{if and .LogoURL .LogoDarkURL}}<img class="client-login-logo client-login-logo--light" src="{{.Base}}{{.LogoURL}}" alt="{{$name}}"><img class="client-login-logo client-login-logo--dark" src="{{.Base}}{{.LogoDarkURL}}" alt="{{$name}}">{{else if .LogoURL}}<img class="client-login-logo" src="{{.Base}}{{.LogoURL}}" alt="{{$name}}">{{else if .LogoDarkURL}}<img class="client-login-logo" src="{{.Base}}{{.LogoDarkURL}}" alt="{{$name}}">{{else}}<span class="brand-symbol" aria-hidden="true"></span><span>{{$name}}</span>{{end}}{{end}}` + providerTemplates)
}

// Presentation affects button artwork only; it never selects an authentication contract.
func providerPresentation(name, logoURL, prefix string) map[string]any {
	demo := strings.HasSuffix(name, " (Demo)")
	name = strings.TrimSuffix(name, " (Demo)")
	brand := ""
	// Only explicit demos may choose fallback artwork by display name.
	for id, artwork := range providerArtwork {
		if name == artwork.Name || name == id || (id == "microsoft-entra" && name == "Microsoft") {
			brand = id
			if demo && logoURL == "" {
				logoURL = ProviderLogoURL(prefix, id)
			}
			break
		}
	}
	return map[string]any{"Name": name, "Demo": demo, "Brand": brand, "LogoURL": logoURL}
}

func readAsset(name string) ([]byte, error) {
	if name == "brand.css" {
		return brandCSS, nil
	}
	if name == "device-verify.js" {
		return deviceVerifyJS, nil
	}
	if name == "provider-buttons.css" || strings.HasPrefix(name, "providers/") {
		return providerAssets.ReadFile(name)
	}
	return ely.Files.ReadFile("assets/" + name)
}

// ProviderLogoURL returns only bundled artwork; unknown authorities use the
// template's monogram instead of fetching third-party images at sign-in.
func ProviderLogoURL(prefix, presetID string) string {
	if presetID == "" || strings.ContainsAny(presetID, "/\\.") {
		return ""
	}
	file := presetID + ".svg"
	if artwork, ok := providerArtwork[presetID]; ok {
		file = artwork.File
	}
	if _, err := providerAssets.ReadFile("providers/" + file); err != nil {
		return ""
	}
	base, err := assetBase(prefix)
	if err != nil {
		return ""
	}
	return base + "providers/" + file
}

func assetBase(prefix string) (string, error) {
	if strings.HasPrefix(prefix, "//") {
		return "", fmt.Errorf("invalid UI issuer path %q", prefix)
	}
	prefix = strings.TrimRight(prefix, "/")
	if prefix != "" && (!strings.HasPrefix(prefix, "/") || path.Clean(prefix) != prefix || strings.ContainsAny(prefix, "\\?#%\r\n\t")) {
		return "", fmt.Errorf("invalid UI issuer path %q", prefix)
	}
	return prefix + AssetPath, nil
}

// BindAssets mounts only the CSS and fonts used by the shared head. The outer
// issuerPathMiddleware removes the issuer prefix before requests reach this mux.
func BindAssets(mux *http.ServeMux) error {
	names := append([]string(nil), stylesheets...)
	names = append(names,
		"htmx.min.js",
		"theme.js",
		"ely-controls.js",
		"ely-patterns.js",
		"ui-controls.js",
		"device-verify.js",
		"geist.woff2", "geist-mono.woff2", "pretendard.woff2",
		"ely/fonts/Inter-Regular.ttf", "ely/fonts/Inter-Medium.ttf",
		"ely/fonts/Inter-SemiBold.ttf", "ely/fonts/Inter-Italic.ttf",
		"ely/fonts/JetBrainsMono-Regular.ttf", "ely/fonts/JetBrainsMono-Medium.ttf",
	)
	if icons, err := providerAssets.ReadDir("providers"); err == nil {
		for _, icon := range icons {
			names = append(names, "providers/"+icon.Name())
		}
	}
	if icons, err := ely.Files.ReadDir("assets/ely/icons"); err == nil {
		for _, entry := range icons {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".svg") {
				names = append(names, "ely/icons/"+entry.Name())
			}
		}
	}
	for _, name := range names {
		body, err := readAsset(name)
		if err != nil {
			return fmt.Errorf("read UI asset %s: %w", name, err)
		}
		contentType := "font/woff2"
		if strings.HasSuffix(name, ".ttf") {
			contentType = "font/ttf"
		} else if strings.HasSuffix(name, ".svg") {
			contentType = "image/svg+xml"
		} else if strings.HasSuffix(name, ".txt") {
			contentType = "text/plain; charset=utf-8"
		} else if strings.HasSuffix(name, ".png") {
			contentType = "image/png"
		} else if strings.HasSuffix(name, ".js") {
			contentType = "text/javascript; charset=utf-8"
		} else if strings.HasSuffix(name, ".css") {
			contentType = "text/css; charset=utf-8"
			// Ely's root font URLs must resolve within the issuer namespace.
			body = bytes.ReplaceAll(body, []byte("/assets/"), nil)
		}
		rawHash := fmt.Sprintf("%x", sha256.Sum256(body))[:12]
		etag := fmt.Sprintf(`"%x"`, sha256.Sum256(body))
		mux.Handle("GET "+AssetPath+name, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", contentType)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			if strings.HasPrefix(contentType, "font/") {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			}
			if v := r.URL.Query().Get("v"); v != "" && v == rawHash {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			} else {
				w.Header().Set("Cache-Control", "public, no-cache")
			}
			w.Header().Set("ETag", etag)
			http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(body))
		}))
	}
	return nil
}
