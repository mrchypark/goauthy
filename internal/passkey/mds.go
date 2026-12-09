package passkey

import (
	"errors"
	"os"

	"github.com/go-webauthn/webauthn/metadata"
	"github.com/go-webauthn/webauthn/metadata/providers/memory"
	"github.com/google/uuid"
)

const maxMDSBytes = 64 << 20

// LoadMDSFile reads a FIDO Metadata Service 3 BLOB, verifies its JWT chain to
// the FIDO root, and builds the in-memory provider used during registration.
// The file is public signed data, so it does not need secret-file permissions.
func LoadMDSFile(path string, allowZeroAAGUID bool) (metadata.Provider, error) {
	if path == "" {
		return nil, errors.New("MDS file path is required")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxMDSBytes {
		return nil, errors.New("MDS file is unavailable")
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 || len(data) > maxMDSBytes {
		return nil, errors.New("MDS file is unavailable")
	}
	return loadMDS(data, allowZeroAAGUID)
}

func loadMDS(data []byte, allowZeroAAGUID bool) (metadata.Provider, error) {
	decoder, err := metadata.NewDecoder(metadata.WithIgnoreEntryParsingErrors())
	if err != nil {
		return nil, err
	}
	payload, err := decoder.DecodeBytes(data)
	if err != nil {
		return nil, err
	}
	parsed, err := decoder.Parse(payload)
	if err != nil {
		return nil, err
	}
	return newMDSProvider(parsed.ToMap(), allowZeroAAGUID)
}

func newMDSProvider(entries map[uuid.UUID]*metadata.Entry, allowZeroAAGUID bool) (metadata.Provider, error) {
	if len(entries) == 0 {
		return nil, errors.New("MDS contains no authenticator entries")
	}
	return memory.New(
		memory.WithMetadata(entries),
		memory.WithValidateEntry(true),
		memory.WithValidateEntryPermitZeroAAGUID(allowZeroAAGUID),
		memory.WithValidateTrustAnchor(true),
		memory.WithValidateStatus(true),
		memory.WithValidateAttestationTypes(true),
	)
}
