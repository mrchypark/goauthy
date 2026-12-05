package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadSecretFileBoundary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client-secret")
	for _, tc := range []struct {
		name, body string
		mode       os.FileMode
		valid      bool
	}{{"owner-only", "fixture-client-secret\n", 0600, true}, {"shared", "fixture-client-secret", 0644, false}, {"empty", "\n", 0600, false}, {"oversized", strings.Repeat("x", 4097), 0600, false}} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tc.body), tc.mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			secret, err := readSecret(path)
			if tc.valid {
				if err != nil || secret != "fixture-client-secret" {
					t.Fatal("valid owner-only secret was not read")
				}
			} else if err == nil {
				t.Fatal("unsafe or invalid secret file accepted")
			}
		})
	}
}
