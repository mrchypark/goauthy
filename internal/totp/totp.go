// Package totp implements RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30s period)
// with constant-time verification and strict step-based replay protection.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// PeriodSeconds is the standard RFC 6238 time-step size.
	PeriodSeconds = 30
	// Digits is the number of decimal digits in each TOTP code.
	Digits = 6
	// SkewSteps permits +/- 1 time step for clock drift between server and authenticator app.
	SkewSteps = 1
	// SecretBytes is the generated secret entropy (160 bits, matching SHA-1 block guidance in RFC 4226).
	SecretBytes = 20
	// minSecretBytes enforces at least 128 bits of entropy for decoded secrets.
	minSecretBytes = 16
	// maxSecretBytes bounds decoded secret size.
	maxSecretBytes = 64
)

var (
	// ErrInvalidSecret indicates a malformed or undersized TOTP shared secret.
	ErrInvalidSecret = errors.New("totp: invalid secret")
	// ErrInvalidCode indicates a code that is not 6 ASCII digits.
	ErrInvalidCode = errors.New("totp: code must be 6 digits")
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateSecret returns a cryptographically random 20-byte TOTP secret.
func GenerateSecret() ([]byte, error) {
	secret := make([]byte, SecretBytes)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	return secret, nil
}

// EncodeSecretBase32 encodes a raw secret as uppercase unpadded Base32.
func EncodeSecretBase32(secret []byte) string {
	return base32NoPad.EncodeToString(secret)
}

// DecodeSecretBase32 parses an unpadded or padded Base32 secret (ignoring spaces and hyphens).
func DecodeSecretBase32(encoded string) ([]byte, error) {
	clean := strings.ToUpper(strings.TrimSpace(encoded))
	clean = strings.ReplaceAll(clean, " ", "")
	clean = strings.ReplaceAll(clean, "-", "")
	clean = strings.TrimRight(clean, "=")
	if clean == "" {
		return nil, ErrInvalidSecret
	}
	raw, err := base32NoPad.DecodeString(clean)
	if err != nil || len(raw) < minSecretBytes || len(raw) > maxSecretBytes {
		return nil, ErrInvalidSecret
	}
	return raw, nil
}

// ProvisioningURI builds a standard otpauth://totp URI for authenticator apps / QR codes.
func ProvisioningURI(issuer, account string, secret []byte) string {
	issuer = strings.TrimSpace(issuer)
	account = strings.TrimSpace(account)
	label := account
	if issuer != "" {
		label = issuer + ":" + account
	}
	q := url.Values{}
	q.Set("secret", EncodeSecretBase32(secret))
	if issuer != "" {
		q.Set("issuer", issuer)
	}
	q.Set("algorithm", "SHA1")
	q.Set("digits", strconv.Itoa(Digits))
	q.Set("period", strconv.Itoa(PeriodSeconds))
	return "otpauth://totp/" + url.PathEscape(label) + "?" + q.Encode()
}

// Step returns the RFC 6238 time-step counter for at.
func Step(at time.Time) int64 {
	unix := at.UTC().Unix()
	if unix < 0 {
		return 0
	}
	return unix / PeriodSeconds
}

// CodeAt computes the 6-digit RFC 6238 TOTP code for secret at time at.
func CodeAt(secret []byte, at time.Time) (string, int64, error) {
	if len(secret) < minSecretBytes || len(secret) > maxSecretBytes {
		return "", 0, ErrInvalidSecret
	}
	step := Step(at)
	return hotp(secret, uint64(step)), step, nil
}

// Verify checks code against secret at time at allowing +/- SkewSteps clock drift.
// Any candidate step <= lastUsedStep is rejected to prevent RFC 6238 §5.2 replay.
// When ok is true, matchedStep must be persisted atomically as the new lastUsedStep.
func Verify(secret []byte, code string, at time.Time, lastUsedStep int64) (matchedStep int64, ok bool) {
	if len(secret) < minSecretBytes || len(secret) > maxSecretBytes {
		return 0, false
	}
	trimmed := strings.TrimSpace(code)
	if len(trimmed) != Digits {
		return 0, false
	}
	for i := 0; i < Digits; i++ {
		if trimmed[i] < '0' || trimmed[i] > '9' {
			return 0, false
		}
	}
	current := Step(at)
	codeBytes := []byte(trimmed)
	for offset := int64(-SkewSteps); offset <= SkewSteps; offset++ {
		candidate := current + offset
		if candidate < 0 || candidate <= lastUsedStep {
			continue
		}
		expected := hotp(secret, uint64(candidate))
		if subtle.ConstantTimeCompare(codeBytes, []byte(expected)) == 1 {
			return candidate, true
		}
	}
	return 0, false
}

func hotp(secret []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, secret)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	truncated := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%0*d", Digits, truncated%1_000_000)
}
