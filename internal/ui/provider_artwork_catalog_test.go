package ui

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestEveryCatalogProviderHasLocalArtwork(t *testing.T) {
	body, err := os.ReadFile("../upstreamprovider/provider_catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog []struct{ ID, Name string }
	if err := json.Unmarshal(body, &catalog); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	if err := BindAssets(mux); err != nil {
		t.Fatal(err)
	}
	tpl, err := NewTemplates("catalog-artwork")
	if err != nil {
		t.Fatal(err)
	}
	type provider struct{ ID, Name, LogoURL, CallbackURI string }
	providers := make([]provider, 0, len(catalog))
	for _, p := range catalog {
		t.Run(p.ID, func(t *testing.T) {
			artwork, ok := providerArtwork[p.ID]
			if !ok || artwork.Name != p.Name {
				t.Fatalf("missing artwork metadata for %s", p.Name)
			}
			path := ProviderLogoURL("/tenant", p.ID)
			if !strings.HasPrefix(path, "/tenant/auth/v1/ui/providers/") {
				t.Fatalf("nonlocal or missing artwork: %q", path)
			}
			w := httptest.NewRecorder()
			http.StripPrefix("/tenant", mux).ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != 200 || w.Body.Len() == 0 {
				t.Fatalf("artwork status=%d", w.Code)
			}
			if strings.HasSuffix(path, ".svg") {
				d := xml.NewDecoder(bytes.NewReader(w.Body.Bytes()))
				for {
					token, err := d.Token()
					if err == io.EOF {
						break
					}
					if err != nil {
						t.Fatal(err)
					}
					el, ok := token.(xml.StartElement)
					if !ok {
						continue
					}
					switch strings.ToLower(el.Name.Local) {
					case "script", "foreignobject", "image":
						t.Fatalf("active/remote SVG element %s", el.Name.Local)
					}
					for _, a := range el.Attr {
						key := strings.ToLower(a.Name.Local)
						if strings.HasPrefix(key, "on") || (key == "href" && !strings.HasPrefix(a.Value, "#")) {
							t.Fatalf("unsafe SVG attribute %s", key)
						}
					}
				}
			}
		})
		providers = append(providers, provider{ID: p.ID, Name: p.Name + " (Demo)", CallbackURI: "https://demo.invalid/callback"})
	}
	var out bytes.Buffer
	if err := tpl.ExecuteTemplate(&out, "login-providers", map[string]any{"Providers": providers, "Language": "ko", "IssuerPath": "/tenant", "Interaction": "demo"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "provider-button__monogram") {
		t.Fatal("catalog provider fell back to an initial")
	}
	if strings.Count(out.String(), `class="provider-demo-note"`) != 1 {
		t.Fatal("demo notice must appear once")
	}
	if ProviderLogoURL("", "vk") == ProviderLogoURL("", "vkid") {
		t.Fatal("VK and VK ID share an asset URL")
	}
	vk, _ := readAsset("providers/vk.svg")
	vkid, _ := readAsset("providers/vkid.svg")
	if len(vkid) == 0 || bytes.Equal(vk, vkid) {
		t.Fatal("VK ID needs its distinct official artwork")
	}
}
