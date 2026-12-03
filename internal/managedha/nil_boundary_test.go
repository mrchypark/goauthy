package managedha_test

import (
	"context"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/apikey"
	"github.com/mrchypark/goauthy/internal/audit"
	"github.com/mrchypark/goauthy/internal/backupschedule"
	"github.com/mrchypark/goauthy/internal/browser"
	"github.com/mrchypark/goauthy/internal/dpop"
	"github.com/mrchypark/goauthy/internal/eventlog"
	"github.com/mrchypark/goauthy/internal/managedha"
)

func TestNilDatabaseFailsClosedAtConsumers(t *testing.T) {
	var db *managedha.Database
	if _, err := apikey.NewStore(db); err == nil {
		t.Fatal("API key store accepted nil DB")
	}
	if _, err := audit.NewStore(db); err == nil {
		t.Fatal("audit store accepted nil DB")
	}
	if _, err := browser.NewStore(db); err == nil {
		t.Fatal("browser store accepted nil DB")
	}
	nonce, err := dpop.NewStore(db).IssueNonce(t.Context(), "client", "key", time.Now())
	if err == nil || nonce != "" {
		t.Fatalf("nonce=%q err=%v", nonce, err)
	}
	if store, err := eventlog.NewStore(db); err == nil || store != nil {
		t.Fatalf("eventlog accepted nil database: store=%v err=%v", store, err)
	}
	schedule := &backupschedule.Schedule{}
	if err := schedule.Run(t.Context(), db, "scope", time.UTC, time.Second, time.Second, func(context.Context) error { return nil }, func(time.Time, bool, error) {}); err == nil || err.Error() != "invalid backup dispatcher configuration" {
		t.Fatalf("schedule accepted nil database: %v", err)
	}
	called := false
	acquired, err := backupschedule.WithLease(t.Context(), db, "scope", time.Second, func(context.Context) error {
		called = true
		return nil
	})
	if err == nil || acquired || called {
		t.Fatalf("acquired=%v called=%v err=%v", acquired, called, err)
	}
}
