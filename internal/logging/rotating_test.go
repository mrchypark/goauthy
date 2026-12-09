package logging

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRotatingWriterWritesDailyFilesAndPrunesOldOnes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	w, err := NewRotatingWriter(filepath.Join(dir, "goauthy.log"), 96*time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.Write([]byte("first\n")); err != nil {
		t.Fatal(err)
	}
	now = now.Add(24 * time.Hour)
	if _, err := w.Write([]byte("second\n")); err != nil {
		t.Fatal(err)
	}
	now = now.Add(72 * time.Hour)
	if _, err := w.Write([]byte("third\n")); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if len(names) != 2 || !strings.Contains(strings.Join(names, ","), "goauthy.2026-12-10.log") || !strings.Contains(strings.Join(names, ","), "goauthy.2026-12-13.log") {
		t.Fatalf("files=%v", names)
	}
	content, err := os.ReadFile(filepath.Join(dir, "goauthy.2026-12-13.log"))
	if err != nil || string(content) != "third\n" {
		t.Fatalf("content=%q err=%v", content, err)
	}
	if info, err := os.Stat(filepath.Join(dir, "goauthy.2026-12-13.log")); err != nil || info.Mode().Perm() != fileMode {
		t.Fatalf("mode=%v err=%v", info.Mode().Perm(), err)
	}
}

func TestRotatingWriterLeavesUnrelatedFilesAndRejectsInvalidConfig(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	unrelated := filepath.Join(dir, "other.log")
	if err := os.WriteFile(unrelated, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	w, err := NewRotatingWriter(filepath.Join(dir, "goauthy.log"), 24*time.Hour, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * 24 * time.Hour)
	if _, err := w.Write([]byte("next\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("closed")); err == nil {
		t.Fatal("closed writer accepted a write")
	}
	if content, err := os.ReadFile(unrelated); err != nil || string(content) != "keep" {
		t.Fatalf("unrelated file changed: %q err=%v", content, err)
	}
	if _, err := NewRotatingWriter("", time.Hour, nil); err == nil {
		t.Fatal("empty path accepted")
	}
	if _, err := NewRotatingWriter(filepath.Join(dir, "goauthy.log"), time.Minute, nil); err == nil {
		t.Fatal("short retention accepted")
	}
	if _, err := NewRotatingWriter(filepath.Join(dir, "missing", "goauthy.log"), time.Hour, nil); err == nil {
		t.Fatal("missing directory accepted")
	}
}

func TestLoggingEnvDefaultsAndValidation(t *testing.T) {
	t.Parallel()
	path, keep, err := FromEnv(func(string) string { return "" })
	if err != nil || path != "" || keep != 7*24*time.Hour {
		t.Fatalf("default path=%q keep=%v err=%v", path, keep, err)
	}
	path, keep, err = FromEnv(func(name string) string {
		switch name {
		case "GOAUTHY_LOG_FILE":
			return "/var/log/goauthy/goauthy.log"
		case "GOAUTHY_LOG_FILE_KEEP_FOR":
			return "48h"
		}
		return ""
	})
	if err != nil || path != "/var/log/goauthy/goauthy.log" || keep != 48*time.Hour {
		t.Fatalf("configured path=%q keep=%v err=%v", path, keep, err)
	}
	if _, _, err := FromEnv(func(name string) string {
		if name == "GOAUTHY_LOG_FILE_KEEP_FOR" {
			return "5m"
		}
		return ""
	}); err == nil {
		t.Fatal("short retention env accepted")
	}
}
