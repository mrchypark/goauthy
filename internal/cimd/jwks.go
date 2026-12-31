package cimd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"io"
	"unicode/utf8"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/mrchypark/goauthy/internal/jsonstrict"
)

const (
	maxJWKSBytes = 24 << 10
	maxJWKSKeys  = 16
	minRSABits   = 2048
	maxRSABits   = 4096
	maxRSAExp    = 1 << 24
)

var supportedClientAuthSigningAlgs = map[string]struct{}{
	string(jose.RS256): {},
	string(jose.RS384): {},
	string(jose.RS512): {},
	string(jose.ES256): {},
	string(jose.ES384): {},
	string(jose.ES512): {},
	string(jose.PS256): {},
	string(jose.PS384): {},
	string(jose.PS512): {},
}

var forbiddenJWKParams = map[string]struct{}{
	"d":   {},
	"p":   {},
	"q":   {},
	"dp":  {},
	"dq":  {},
	"qi":  {},
	"oth": {},
	"k":   {},
}

// SupportedClientAuthSigningAlg reports whether alg is an asymmetric signing
// algorithm supported for CIMD private_key_jwt client authentication.
func SupportedClientAuthSigningAlg(alg string) bool {
	_, ok := supportedClientAuthSigningAlgs[alg]
	return ok
}

// ParsePublicJWKS validates a JWKS JSON document, ensures no key contains
// private or symmetric key parameters, retains only valid public asymmetric
// signing keys compatible with signingAlg, and returns both the key set and
// its canonical JSON encoding.
func ParsePublicJWKS(raw []byte, signingAlg string) (*jose.JSONWebKeySet, string, error) {
	if !SupportedClientAuthSigningAlg(signingAlg) || len(raw) == 0 || len(raw) > maxJWKSBytes || !utf8.Valid(raw) || jsonstrict.RejectDuplicateKeys(raw) != nil {
		return nil, "", errInvalidMetadata
	}
	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil || dec.Decode(new(any)) != io.EOF {
		return nil, "", errInvalidMetadata
	}
	if len(doc.Keys) == 0 || len(doc.Keys) > maxJWKSKeys {
		return nil, "", errInvalidMetadata
	}
	filtered := make([]jose.JSONWebKey, 0, len(doc.Keys))
	for _, rawKey := range doc.Keys {
		var keyFields map[string]json.RawMessage
		if err := json.Unmarshal(rawKey, &keyFields); err != nil || len(keyFields) == 0 {
			return nil, "", errInvalidMetadata
		}
		for param := range keyFields {
			if _, forbidden := forbiddenJWKParams[param]; forbidden {
				return nil, "", errInvalidMetadata
			}
		}
		if rawOps, hasOps := keyFields["key_ops"]; hasOps {
			var ops []string
			if err := json.Unmarshal(rawOps, &ops); err != nil || !containsString(ops, "verify") {
				continue
			}
		}
		var jwk jose.JSONWebKey
		if err := json.Unmarshal(rawKey, &jwk); err != nil {
			// Skip unrelated keys using an unsupported kty/crv (e.g., OKP alongside RS256).
			continue
		}
		if !jwk.Valid() || !jwk.IsPublic() {
			return nil, "", errInvalidMetadata
		}
		if jwk.Use != "" && jwk.Use != "sig" {
			continue
		}
		if jwk.Algorithm != "" && jwk.Algorithm != signingAlg {
			continue
		}
		if !jwkMatchesSigningAlg(jwk.Key, signingAlg) {
			continue
		}
		clean := jose.JSONWebKey{
			Key:       jwk.Key,
			KeyID:     jwk.KeyID,
			Algorithm: jwk.Algorithm,
			Use:       "sig",
		}
		filtered = append(filtered, clean)
	}
	if len(filtered) == 0 {
		return nil, "", errInvalidMetadata
	}
	keySet := &jose.JSONWebKeySet{Keys: filtered}
	canonical, err := json.Marshal(keySet)
	if err != nil || len(canonical) > maxJWKSBytes {
		return nil, "", errInvalidMetadata
	}
	return keySet, string(canonical), nil
}

func jwkMatchesSigningAlg(pub any, signingAlg string) bool {
	switch signingAlg {
	case string(jose.RS256), string(jose.RS384), string(jose.RS512),
		string(jose.PS256), string(jose.PS384), string(jose.PS512):
		key, ok := pub.(*rsa.PublicKey)
		if !ok || key == nil || key.N == nil {
			return false
		}
		bits := key.N.BitLen()
		return bits >= minRSABits && bits <= maxRSABits && key.E >= 3 && key.E <= maxRSAExp && key.E%2 == 1
	case string(jose.ES256):
		key, ok := pub.(*ecdsa.PublicKey)
		return ok && key != nil && key.Curve == elliptic.P256()
	case string(jose.ES384):
		key, ok := pub.(*ecdsa.PublicKey)
		return ok && key != nil && key.Curve == elliptic.P384()
	case string(jose.ES512):
		key, ok := pub.(*ecdsa.PublicKey)
		return ok && key != nil && key.Curve == elliptic.P521()
	default:
		return false
	}
}
