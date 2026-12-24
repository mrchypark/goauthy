package storage

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/mrchypark/rhiza"
)

func TestWatchTablesAndTipWithRhizaDB(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dir := t.TempDir()
	db, err := rhiza.Open(ctx, rhiza.Config{
		DataDir: filepath.Join(dir, "data"),
		NodeID:  "node-1",
	})
	if err != nil {
		t.Fatalf("open rhiza db: %v", err)
	}
	defer func() { _ = db.Close() }()

	if _, err := db.Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "create-watch-table",
		Statements: []rhiza.SQLStatement{
			{SQL: `CREATE TABLE watch_items (id TEXT PRIMARY KEY) STRICT`},
		},
	}); err != nil {
		t.Fatalf("create table: %v", err)
	}

	tableCh, cancelTable, ok := WatchTables(db, "watch_items")
	if !ok || tableCh == nil {
		t.Fatal("WatchTables did not attach to *rhiza.DB")
	}
	defer cancelTable()

	tipCh, cancelTip, ok := WatchTip(db)
	if !ok || tipCh == nil {
		t.Fatal("WatchTip did not attach to *rhiza.DB")
	}
	defer cancelTip()

	if _, err := db.Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "insert-watch-item",
		Statements: []rhiza.SQLStatement{
			{SQL: `INSERT INTO watch_items (id) VALUES (?)`, Args: []any{"a"}},
		},
	}); err != nil {
		t.Fatalf("insert row: %v", err)
	}

	select {
	case tip, open := <-tableCh:
		if !open || tip == 0 {
			t.Fatalf("WatchTables unexpected event: tip=%d open=%v", tip, open)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for WatchTables wakeup")
	}

	select {
	case tip, open := <-tipCh:
		if !open || tip == 0 {
			t.Fatalf("WatchTip unexpected event: tip=%d open=%v", tip, open)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for WatchTip wakeup")
	}
}

func TestWatchTablesFallbackForNonWatcher(t *testing.T) {
	t.Parallel()
	ch, cancel, ok := WatchTables(struct{}{}, "event_log")
	if ok || ch != nil {
		t.Fatalf("expected fallback for non-watcher, got ok=%v ch=%v", ok, ch)
	}
	cancel()

	ch, cancel, ok = WatchTip(nil)
	if ok || ch != nil {
		t.Fatalf("expected fallback for nil db, got ok=%v ch=%v", ok, ch)
	}
	cancel()
}
