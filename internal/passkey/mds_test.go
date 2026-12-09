package passkey

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/go-webauthn/webauthn/metadata"
	"github.com/google/uuid"
)

func TestMDSProviderValidation(t *testing.T) {
	t.Parallel()
	aaguid := uuid.MustParse("2b0e1f9e-4f0b-4f5e-9b1a-6c3d2e1f0a9b")
	if _, err := newMDSProvider(nil, false); err == nil {
		t.Fatal("empty metadata was accepted")
	}
	provider, err := newMDSProvider(map[uuid.UUID]*metadata.Entry{aaguid: {AaGUID: aaguid}}, false)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := provider.GetEntry(t.Context(), aaguid)
	if err != nil || entry == nil || entry.AaGUID != aaguid || !provider.GetValidateEntry(t.Context()) || !provider.GetValidateTrustAnchor(t.Context()) {
		t.Fatalf("entry=%+v err=%v", entry, err)
	}
	permit, err := newMDSProvider(map[uuid.UUID]*metadata.Entry{uuid.Nil: {}}, true)
	if err != nil || !permit.GetValidateEntryPermitZeroAAGUID(t.Context()) {
		t.Fatalf("zero AAGUID permit err=%v", err)
	}
}

func TestLoadMDSFileRejectsUnavailableInput(t *testing.T) {
	t.Parallel()
	if _, err := LoadMDSFile("", false); err == nil {
		t.Fatal("empty path accepted")
	}
	if _, err := LoadMDSFile(filepath.Join(t.TempDir(), "missing.jwt"), false); err == nil {
		t.Fatal("missing file accepted")
	}
	path := filepath.Join(t.TempDir(), "invalid.jwt")
	if err := os.WriteFile(path, []byte("not a metadata blob"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMDSFile(path, false); err == nil {
		t.Fatal("invalid metadata accepted")
	}
}
