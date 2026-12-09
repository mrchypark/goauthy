// Package logging provides the optional rolling application log sink. The
// default process output stays authoritative; the file sink mirrors the same
// records for deployments that cannot collect stdout.
package logging

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	fileMode      = 0o600
	dateLayout    = "2006-01-02"
	minRetention  = time.Hour
	defaultPrefix = "goauthy"
)

// RotatingWriter appends one file per UTC day and removes files older than
// the retention window. It is safe for concurrent writes.
type RotatingWriter struct {
	mu      sync.Mutex
	dir     string
	base    string
	ext     string
	keep    time.Duration
	now     func() time.Time
	day     string
	file    *os.File
	closed  bool
	written bool
}

// NewRotatingWriter validates the base path and opens today's file. The base
// path may be relative; the parent directory must already exist.
func NewRotatingWriter(path string, keep time.Duration, now func() time.Time) (*RotatingWriter, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("log file path is required")
	}
	if keep < minRetention {
		return nil, fmt.Errorf("log retention must be at least %s", minRetention)
	}
	if now == nil {
		now = time.Now
	}
	dir, name := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	base, ext := name, ""
	if dot := strings.LastIndex(name, "."); dot > 0 {
		base, ext = name[:dot], name[dot:]
	}
	if base == "" {
		base = defaultPrefix
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return nil, errors.New("log directory is unavailable")
	}
	w := &RotatingWriter{dir: dir, base: base, ext: ext, keep: keep, now: now}
	if err := w.rotateLocked(w.now().UTC()); err != nil {
		return nil, err
	}
	w.cleanupLocked(w.now().UTC())
	return w, nil
}

func (w *RotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, errors.New("log writer is closed")
	}
	now := w.now().UTC()
	if day := now.Format(dateLayout); day != w.day {
		if err := w.rotateLocked(now); err != nil {
			return 0, err
		}
		w.cleanupLocked(now)
	}
	n, err := w.file.Write(p)
	if n > 0 {
		w.written = true
	}
	return n, err
}

// Close closes the current file. It is safe to call more than once.
func (w *RotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

func (w *RotatingWriter) rotateLocked(now time.Time) error {
	day := now.Format(dateLayout)
	if w.file != nil && day == w.day {
		return nil
	}
	name := w.base + "." + day + w.ext
	file, err := os.OpenFile(filepath.Join(w.dir, name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, fileMode)
	if err != nil {
		return err
	}
	if w.file != nil {
		_ = w.file.Close()
	}
	w.file, w.day = file, day
	return nil
}

// cleanupLocked removes only files that match this writer's base name and
// date layout. Unrelated files in the directory are never touched.
func (w *RotatingWriter) cleanupLocked(now time.Time) {
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return
	}
	cutoff := now.Add(-w.keep)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		day, ok := w.parseDay(entry.Name())
		if !ok || !day.Before(cutoff) {
			continue
		}
		_ = os.Remove(filepath.Join(w.dir, entry.Name()))
	}
}

func (w *RotatingWriter) parseDay(name string) (time.Time, bool) {
	prefix := w.base + "."
	if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, w.ext) {
		return time.Time{}, false
	}
	stamp := strings.TrimSuffix(strings.TrimPrefix(name, prefix), w.ext)
	day, err := time.ParseInLocation(dateLayout, stamp, time.UTC)
	if err != nil {
		return time.Time{}, false
	}
	return day, true
}

// FromEnv reads GOAUTHY_LOG_FILE and GOAUTHY_LOG_FILE_KEEP_FOR. An empty path
// disables the file sink. The default retention is seven days.
func FromEnv(getenv func(string) string) (string, time.Duration, error) {
	path := strings.TrimSpace(getenv("GOAUTHY_LOG_FILE"))
	keep := 7 * 24 * time.Hour
	if raw := strings.TrimSpace(getenv("GOAUTHY_LOG_FILE_KEEP_FOR")); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil || parsed < minRetention {
			return "", 0, fmt.Errorf("GOAUTHY_LOG_FILE_KEEP_FOR must be at least %s", minRetention)
		}
		keep = parsed
	}
	return path, keep, nil
}

// Configure installs the file sink as a mirror of the default slog output. It
// returns a closer that must run before process exit.
func Configure(path string, keep time.Duration, stderr io.Writer, now func() time.Time) (io.Closer, error) {
	w, err := NewRotatingWriter(path, keep, now)
	if err != nil {
		return nil, err
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(io.MultiWriter(stderr, w), nil)))
	return w, nil
}
