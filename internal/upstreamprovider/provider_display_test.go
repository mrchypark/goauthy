package upstreamprovider

import "testing"

func TestDisplayPresetUsesCompleteAuthority(t *testing.T) {
	for _, id := range []string{"google", "github", "vkid", "naver", "linear", "mailcow"} {
		cfg := presetConfig(catalogPreset(t, id))
		if DisplayPresetID(cfg) != id {
			t.Fatalf("missing display preset %s", id)
		}
		cfg.RuntimeVersion = "old-version"
		if DisplayPresetID(cfg) != id {
			t.Fatal("artwork depended on subject parsing version")
		}
		cfg.TokenEndpoint = "https://unrelated.example/token"
		if DisplayPresetID(cfg) != "" {
			t.Fatal("mixed authority inherited trusted provider artwork")
		}
	}
}
