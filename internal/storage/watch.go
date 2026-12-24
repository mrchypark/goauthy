package storage

type tableWatcher interface {
	WatchTables(tables ...string) (<-chan uint64, func(), error)
}

type tipWatcher interface {
	WatchTip() (<-chan uint64, func(), error)
}

// WatchTables subscribes to zero-consensus local apply wakeups for any
// committed batch modifying the named tables (Rhiza v0.53+). When db does not
// support WatchTables (for example test doubles or legacy compatibility builds)
// or the subscription cannot be opened, it returns (nil, noop, false) so
// callers seamlessly fall back to ticker polling.
func WatchTables(db any, tables ...string) (<-chan uint64, func(), bool) {
	if len(tables) == 0 {
		return nil, func() {}, false
	}
	w, ok := db.(tableWatcher)
	if !ok || w == nil {
		return nil, func() {}, false
	}
	ch, cancel, err := w.WatchTables(tables...)
	if err != nil || ch == nil {
		return nil, func() {}, false
	}
	if cancel == nil {
		cancel = func() {}
	}
	return ch, cancel, true
}

// WatchTip subscribes to zero-consensus local apply wakeups whenever local
// materialized state advances (Rhiza v0.52+). When unsupported, it returns
// (nil, noop, false).
func WatchTip(db any) (<-chan uint64, func(), bool) {
	w, ok := db.(tipWatcher)
	if !ok || w == nil {
		return nil, func() {}, false
	}
	ch, cancel, err := w.WatchTip()
	if err != nil || ch == nil {
		return nil, func() {}, false
	}
	if cancel == nil {
		cancel = func() {}
	}
	return ch, cancel, true
}
