package totp

import (
	"strings"
	"testing"
	"time"
)

func TestRFC6238TestVectors(t *testing.T) {
	// Official RFC 6238 Appendix B SHA-1 secret: ASCII "12345678901234567890"
	secret := []byte("12345678901234567890")
	cases := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	}
	for _, tc := range cases {
		at := time.Unix(tc.unix, 0).UTC()
		got, step, err := CodeAt(secret, at)
		if err != nil {
			t.Fatalf("unix=%d err=%v", tc.unix, err)
		}
		if got != tc.want {
			t.Fatalf("unix=%d got=%s want=%s", tc.unix, got, tc.want)
		}
		matched, ok := Verify(secret, tc.want, at, -1)
		if !ok || matched != step {
			t.Fatalf("unix=%d verify failed: ok=%v matched=%d wantStep=%d", tc.unix, ok, matched, step)
		}
	}
}

func TestVerifySkewAndReplayProtection(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_015, 0).UTC()
	prevCode, prevStep, err := CodeAt(secret, now.Add(-30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	curCode, curStep, err := CodeAt(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	nextCode, nextStep, err := CodeAt(secret, now.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	tooOldCode, _, err := CodeAt(secret, now.Add(-60*time.Second))
	if err != nil {
		t.Fatal(err)
	}

	if step, ok := Verify(secret, prevCode, now, -1); !ok || step != prevStep {
		t.Fatalf("prev step should pass within skew: ok=%v step=%d", ok, step)
	}
	if step, ok := Verify(secret, nextCode, now, -1); !ok || step != nextStep {
		t.Fatalf("next step should pass within skew: ok=%v step=%d", ok, step)
	}
	if _, ok := Verify(secret, tooOldCode, now, -1); ok {
		t.Fatal("code outside +/-1 skew must be rejected")
	}
	// Replay of current step or any earlier step must be rejected.
	if _, ok := Verify(secret, curCode, now, curStep); ok {
		t.Fatal("replayed current step must be rejected")
	}
	if _, ok := Verify(secret, prevCode, now, curStep); ok {
		t.Fatal("older step <= lastUsedStep must be rejected")
	}
	// Next step strictly greater than curStep must still be accepted.
	if step, ok := Verify(secret, nextCode, now, curStep); !ok || step != nextStep {
		t.Fatalf("next step > curStep must pass: ok=%v step=%d", ok, step)
	}
}

func TestSecretEncodingAndProvisioningURI(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	encoded := EncodeSecretBase32(secret)
	if strings.Contains(encoded, "=") {
		t.Fatalf("encoded secret must be unpadded: %s", encoded)
	}
	decoded, err := DecodeSecretBase32(strings.ToLower(encoded[:4] + " " + encoded[4:8] + "-" + encoded[8:]))
	if err != nil {
		t.Fatal(err)
	}
	if string(decoded) != string(secret) {
		t.Fatal("round-trip decoded secret mismatch")
	}
	if _, err := DecodeSecretBase32("AAAA"); err == nil {
		t.Fatal("short secret must be rejected")
	}
	uri := ProvisioningURI("GoAuthy", "alice@example.test", secret)
	for _, want := range []string{"otpauth://totp/GoAuthy:alice@example.test?", "secret=" + encoded, "issuer=GoAuthy", "algorithm=SHA1", "digits=6", "period=30"} {
		if !strings.Contains(uri, want) {
			t.Fatalf("URI %q missing %q", uri, want)
		}
	}
}
