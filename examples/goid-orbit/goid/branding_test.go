package goid

import (
	_ "embed"
	"encoding/json"
	"testing"

	"github.com/mrchypark/goauthy/internal/branding"
)

//go:embed branding.example.json
var brandingExample []byte

func TestBrandingExample(t *testing.T) {
	var theme branding.Theme
	if err := json.Unmarshal(brandingExample, &theme); err != nil {
		t.Fatalf("decode branding example: %v", err)
	}
	if err := theme.Validate(); err != nil {
		t.Fatalf("validate branding example: %v", err)
	}
	if err := theme.ValidateWriteContrast(); err != nil {
		t.Fatalf("validate branding example contrast: %v", err)
	}
}
