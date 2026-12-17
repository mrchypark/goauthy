// goauthy-migrate transfers logical GoAuthy records between offline Local stores.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"github.com/mrchypark/goauthy/internal/oidc"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"

	"filippo.io/age"
	"github.com/mrchypark/goauthy/internal/securefile"
	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

const legacy = "v0.30.3"
const current = "v0.42.0"
const header = "GoAuthy logical migration v1\nschema=127\nsource=rhiza-v0.30.3\n"
const usage = "goauthy-migrate inspect | export --output FILE --key-file RECIPIENTS | {import|verify} --input FILE --key-file IDENTITIES --sha256 HEX"

// The release build pins the exact sibling exporter. Never search PATH.
var exporterSHA256 string

func sdk() string {
	info, ok := debug.ReadBuildInfo()
	if ok {
		for _, dep := range info.Deps {
			if dep.Path == "github.com/mrchypark/rhiza" && dep.Replace == nil {
				return dep.Version
			}
		}
	}
	return ""
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "goauthy-migrate:", err)
		os.Exit(1)
	}
}

func dispatch(ctx context.Context, args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return errors.New("cannot locate migration executables")
	}
	name := filepath.Join(filepath.Dir(exe), "goauthy-migrate-v2")
	f, err := os.Open(name)
	if err != nil {
		return errors.New("missing v2 exporter")
	}
	defer f.Close()
	if err = checkDigest(f, exporterSHA256); err != nil {
		return err
	}
	c := exec.CommandContext(ctx, name, args...)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	if err = c.Run(); err != nil {
		return errors.New("legacy operation failed")
	}
	return nil
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	op := args[0]
	if op == "--help" || op == "-h" {
		fmt.Println(usage)
		return nil
	}
	version := sdk()
	source := op == "export" || op == "inspect"
	if !source && op != "import" && op != "verify" {
		return errors.New(usage)
	}
	if storage.SchemaVersion() != 127 {
		return errors.New("requires GoAuthy schema 127")
	}
	if source && version == current && exporterSHA256 != "" {
		return dispatch(ctx, args)
	}
	if (source && version != legacy) || (!source && version != current) {
		return errors.New("incompatible Rhiza build for command")
	}
	set := flag.NewFlagSet(op, flag.ContinueOnError)
	set.SetOutput(io.Discard)
	var input, output, key, digest string
	if op != "inspect" {
		set.StringVar(&key, "key-file", "", "")
	}
	if op == "export" {
		set.StringVar(&output, "output", "", "")
	}
	if !source {
		set.StringVar(&input, "input", "", "")
		set.StringVar(&digest, "sha256", "", "")
	}
	if set.Parse(args[1:]) != nil || set.NArg() != 0 || op == "export" && output == "" || !source && (input == "" || digest == "") || op != "inspect" && key == "" {
		return errors.New(usage)
	}
	cfg, err := migrationConfig()
	if err != nil {
		return err
	}
	binding, err := keyBinding()
	if err != nil {
		return err
	}
	binding += fmt.Sprintf("node=%q\n", cfg.NodeID)
	if op == "inspect" {
		if err = withStore(ctx, cfg, false, func(db *rhiza.DB) error { return exportSQL(ctx, db, io.Discard) }); err != nil {
			return err
		}
		fmt.Printf("validated schema=127 source=%s format=2\n", version)
		return nil
	}
	if source {
		keys, err := os.ReadFile(key)
		if err != nil || len(keys) > 1<<20 {
			return errors.New("cannot read recipients")
		}
		recipients, err := age.ParseRecipients(bytes.NewReader(keys))
		if err != nil || len(recipients) == 0 {
			return errors.New("invalid age recipients")
		}
		return writeBundle(output, recipients, binding, func(w io.Writer) error {
			return withStore(ctx, cfg, false, func(db *rhiza.DB) error { return exportSQL(ctx, db, w) })
		})
	}
	keys, err := securefile.Read(key, 1<<20)
	if err != nil {
		return errors.New("cannot read private age identities, check permissions")
	}
	ids, err := age.ParseIdentities(bytes.NewReader(keys))
	if err != nil || len(ids) == 0 {
		return errors.New("invalid age identities")
	}
	// Authenticate the entire ciphertext before even creating the target.
	f, err := os.Open(input)
	if err != nil {
		return errors.New("cannot open encrypted bundle")
	}
	defer f.Close()
	if err = checkDigest(f, digest); err != nil {
		return err
	}
	read := func(fn func(io.Reader) error) error { return readBundle(f, ids, digest, binding, fn) }
	if err = read(func(r io.Reader) error { _, err := io.Copy(io.Discard, r); return err }); err != nil {
		return errors.New("bundle authentication or format check failed")
	}
	if op == "import" {
		err = withStore(ctx, cfg, true, func(db *rhiza.DB) error {
			return read(func(r io.Reader) error { return importSQL(ctx, db, r) })
		})
		if err != nil {
			return fmt.Errorf("import failed, quarantine any partial target: %w", err)
		}
	}
	err = withStore(ctx, cfg, false, func(db *rhiza.DB) error {
		return read(func(r io.Reader) error { return verifySQL(ctx, db, r) })
	})
	if err != nil {
		return fmt.Errorf("verification failed, do not start target: %w", err)
	}
	fmt.Printf("%s verified schema=127 target=%s format=3\n", op, version)
	return nil
}

func checkDigest(f *os.File, want string) error {
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || len(want) != 64 {
		return errors.New("expected regular file and trusted SHA-256")
	}
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil || hex.EncodeToString(h.Sum(nil)) != want {
		return errors.New("SHA-256 mismatch")
	}
	return nil
}

func writeBundle(path string, recipients []age.Recipient, binding string, fn func(io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".goauthy-migration-*")
	if err != nil {
		return errors.New("cannot create private output")
	}
	defer os.Remove(f.Name())
	defer f.Close()
	h := sha256.New()
	w, err := age.Encrypt(io.MultiWriter(f, h), recipients...)
	if err != nil {
		return errors.New("cannot encrypt")
	}
	if _, err = io.WriteString(w, header+binding); err != nil {
		return errors.New("cannot write header")
	}
	if err = fn(w); err != nil {
		return err
	}
	if w.Close() != nil || f.Sync() != nil || f.Close() != nil || os.Link(f.Name(), path) != nil {
		return errors.New("cannot publish bundle, use a new path on a filesystem with hard links")
	}
	fmt.Printf("sha256=%x\n", h.Sum(nil))
	return nil
}

func readBundle(f *os.File, ids []age.Identity, want, binding string, fn func(io.Reader) error) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	h := sha256.New()
	r, err := age.Decrypt(io.TeeReader(f, h), ids...)
	if err != nil {
		return errors.New("age decryption failed")
	}
	buf := make([]byte, len(header+binding))
	if _, err = io.ReadFull(r, buf); err != nil || string(buf) != header+binding {
		return errors.New("invalid migration header")
	}
	if err = fn(r); err != nil {
		return err
	}
	if n, err := io.Copy(io.Discard, r); err != nil || n != 0 || hex.EncodeToString(h.Sum(nil)) != want {
		return errors.New("incomplete or modified bundle")
	}
	return nil
}

func keyBinding() (string, error) {
	dir, active, issuer := os.Getenv("GOAUTHY_MASTER_KEY_DIR"), os.Getenv("GOAUTHY_ACTIVE_MASTER_KEY_ID"), os.Getenv("GOAUTHY_ISSUER")
	bad := errors.New("valid issuer and complete master key directory required")
	if _, err := oidc.LoadKeyring(dir, active); err != nil || issuer == "" {
		return "", bad
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", bad
	}
	h := sha256.New()
	fmt.Fprintf(h, "%q %q\n", issuer, active)
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		key, err := securefile.Read(filepath.Join(dir, name), 1<<20)
		if err != nil {
			return "", bad
		}
		fmt.Fprintf(h, "%q %x\n", name, sha256.Sum256(bytes.TrimSpace(key)))
	}
	return fmt.Sprintf("keyring=%x\n", h.Sum(nil)), nil
}
