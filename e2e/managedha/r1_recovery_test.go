//go:build e2e

package managedha_e2e_test

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/network"
)

// T1-R1-01
func TestManagedHAR1ResolveExecuteCommittedSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, false)
	fx.readyAll(t, ctx)

	if _, err := fx.hosts[0].Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "r1-schema",
		SQL:       "CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT) STRICT",
	}); err != nil {
		t.Fatalf("create table: %v", err)
	}

	fx.s3.holdArchivePut.Store(true)
	reqCtx, cancelReq := context.WithCancel(ctx)
	var wg sync.WaitGroup
	t.Cleanup(func() {
		fx.s3.releaseArchivePut()
		cancelReq()
		wg.Wait()
	})

	req := rhiza.ExecuteRequest{
		RequestID: "r1-commit-1",
		Statements: []rhiza.SQLStatement{
			{SQL: "INSERT INTO items VALUES (1, 'one') RETURNING id", WantRows: true},
		},
	}
	type execOutcome struct {
		resp rhiza.ExecuteResponse
		err  error
	}
	done := make(chan execOutcome, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		resp, err := fx.hosts[0].Execute(reqCtx, req)
		done <- execOutcome{resp: resp, err: err}
	}()

	select {
	case <-fx.s3.archiveEntered:
	case out := <-done:
		t.Fatalf("Execute finished before archive gate: resp=%+v err=%v", out.resp, out.err)
	case <-ctx.Done():
		t.Fatalf("timed out waiting for archive gate: %v", ctx.Err())
	}

	var expectedSlot uint64
	for expectedSlot == 0 {
		st, err := fx.hosts[0].RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: req.RequestID})
		if err == nil && st.Receipt != nil && st.State == string(rhiza.MutationCommitted) {
			expectedSlot = st.Receipt.Slot
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for local commit status: %v (last err=%v)", ctx.Err(), err)
		case <-time.After(15 * time.Millisecond):
		}
	}

	cancelReq()
	out := <-done
	if !errors.Is(out.err, rhiza.ErrCommitUnknown) {
		t.Fatalf("expected ErrCommitUnknown on post-apply S3 outage, got resp=%+v err=%v", out.resp, out.err)
	}

	fx.s3.releaseArchivePut()
	recovered, err := fx.hosts[0].RecoverRequest(ctx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: req.RequestID})
	if err != nil || recovered.SQL == nil || recovered.SQL.Slot != expectedSlot || recovered.SQL.Status != rhiza.MutationCommitted {
		t.Fatalf("RecoverRequest failed: recovered=%+v err=%v", recovered, err)
	}
	if len(recovered.SQL.Statements) != 1 || !reflect.DeepEqual(recovered.SQL.Statements[0].Rows, [][]any{{int64(1)}}) {
		t.Fatalf("recovered statements=%+v, want [[1]]", recovered.SQL.Statements)
	}

	replay, err := fx.hosts[0].Execute(ctx, req)
	if err != nil || replay.Slot != expectedSlot {
		t.Fatalf("replay Execute failed: replay=%+v err=%v", replay, err)
	}
	rows, err := fx.hosts[0].Query(ctx, rhiza.QueryRequest{SQL: "SELECT COUNT(*) FROM items", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(rows.Rows) != 1 || rows.Rows[0][0] != int64(1) {
		t.Fatalf("expected exactly 1 row after recovery replay, got %+v err=%v", rows, err)
	}

	// Verify GoAuthy M1 ResolveExecute implementation passes committed SQL recovery tests with 0 skips.
	requireGoTestPassZeroSkip(t, "./internal/managedha", "^TestHostResolveExecuteBeforeAckDurabilityFaultAndReopen$|^TestDatabasePreservesSQLAndUnknown$", 150*time.Second)
}

// T1-R1-02
func TestManagedHAR1ResolveExecuteRejectedSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, false)
	fx.readyAll(t, ctx)

	if _, err := fx.hosts[0].Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "r1-rej-schema",
		SQL:       "CREATE TABLE guard (id INTEGER PRIMARY KEY) STRICT",
	}); err != nil {
		t.Fatalf("create table: %v", err)
	}

	fx.s3.holdArchivePut.Store(true)
	reqCtx, cancelReq := context.WithCancel(ctx)
	var wg sync.WaitGroup
	t.Cleanup(func() {
		fx.s3.releaseArchivePut()
		cancelReq()
		wg.Wait()
	})

	one := int64(1)
	req := rhiza.ExecuteRequest{
		RequestID: "r1-reject-1",
		Statements: []rhiza.SQLStatement{
			{SQL: "UPDATE guard SET id=2 WHERE id=999", ExpectedRowsAffected: &one},
		},
	}
	done := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := fx.hosts[0].Execute(reqCtx, req)
		done <- err
	}()

	select {
	case <-fx.s3.archiveEntered:
	case err := <-done:
		t.Fatalf("Execute finished before archive gate: err=%v", err)
	case <-ctx.Done():
		t.Fatalf("timed out waiting for archive gate: %v", ctx.Err())
	}

	for {
		st, err := fx.hosts[0].RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: req.RequestID})
		if err == nil && st.Receipt != nil && st.Receipt.Status == rhiza.MutationRejected {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for rejected status: %v", ctx.Err())
		case <-time.After(15 * time.Millisecond):
		}
	}

	cancelReq()
	if err := <-done; !errors.Is(err, rhiza.ErrCommitUnknown) {
		t.Fatalf("expected ErrCommitUnknown on rejected S3 outage, got %v", err)
	}

	fx.s3.releaseArchivePut()
	recovered, err := fx.hosts[0].RecoverRequest(ctx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: req.RequestID})
	if err != nil || recovered.SQL == nil || recovered.SQL.Status != rhiza.MutationRejected || recovered.SQL.ErrorCode != rhiza.MutationErrorCodePreconditionFailed {
		t.Fatalf("recovered rejected outcome=%+v err=%v", recovered, err)
	}
	rows, err := fx.hosts[0].Query(ctx, rhiza.QueryRequest{SQL: "SELECT COUNT(*) FROM guard", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(rows.Rows) != 1 || rows.Rows[0][0] != int64(0) {
		t.Fatalf("expected 0 rows after rejected recovery, got %+v err=%v", rows, err)
	}

	requireGoTestPassZeroSkip(t, "./internal/managedha", "^TestDatabaseUnsupportedAndRejectedStayFailures$|^TestDatabaseResolveExecuteOutcomeMapping$", 150*time.Second)
}

// T1-R1-03
func TestManagedHAR1ResolveExecuteUnknownOrExpired(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, false)
	fx.readyAll(t, ctx)

	_, err := fx.hosts[0].RecoverRequest(ctx, rhiza.RequestStatusRequest{
		Kind:      "sql",
		RequestID: "r1-never-submitted",
	})
	if !errors.Is(err, rhiza.ErrCommitUnknown) {
		t.Fatalf("RecoverRequest for unknown ID = %v, want ErrCommitUnknown", err)
	}

	st, err := fx.hosts[0].RequestStatus(ctx, rhiza.RequestStatusRequest{
		Kind:      "sql",
		RequestID: "r1-never-submitted",
	})
	if err != nil || st.State != "unknown_or_expired" || st.Receipt != nil {
		t.Fatalf("RequestStatus unknown = %+v err=%v", st, err)
	}

	requireGoTestPassZeroSkip(t, "./internal/managedha", "^TestDatabaseResolveExecuteValidation$|^TestDatabaseResolveExecuteOutcomeMapping$", 150*time.Second)
}

// T1-R1-04
func TestManagedHAR1RequestStatusReadsCommittedAndPending(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, false)
	fx.readyAll(t, ctx)

	resp, err := fx.hosts[0].Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "r1-status-ok",
		SQL:       "CREATE TABLE status_check (id INTEGER PRIMARY KEY) STRICT",
	})
	if err != nil || resp.Status != rhiza.MutationCommitted {
		t.Fatalf("execute committed: %+v err=%v", resp, err)
	}

	st, err := fx.hosts[0].RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: "r1-status-ok"})
	if err != nil || st.State != string(rhiza.MutationCommitted) || st.Receipt == nil || st.Receipt.Slot != resp.Slot {
		t.Fatalf("RequestStatus committed = %+v err=%v", st, err)
	}

	missing, err := fx.hosts[0].RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: "r1-status-none"})
	if err != nil || missing.State != "unknown_or_expired" {
		t.Fatalf("RequestStatus unknown = %+v err=%v", missing, err)
	}

	requireGoTestPassZeroSkip(t, "./internal/managedha", "^TestDatabaseRequestStatusDelegationAndErrors$|^TestHostStorageMigrateAndRequestStatus$", 150*time.Second)
}

// T1-R1-05
func TestManagedHAR1MigrationStatusWithManagedDatabase(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	cluster := newManagedContainerCluster(t, false)
	cluster.waitAllReady(ctx)

	for i := range cluster.pods {
		waitHTTPStatus(t, ctx, cluster.baseURL(i)+"/readyz", http.StatusNoContent, func() string {
			return cluster.logs(i)
		})
	}
	requireGoTestPassZeroSkip(t, "./internal/storage", "Migration|ExecuteRecovery", 120*time.Second)
	requireGoTestPassZeroSkip(t, "./internal/managedha", "^TestManagedHostFreshMigration$", 120*time.Second)
}

// T1-R1-06
func TestManagedHAR1FocusCheckBaseline(t *testing.T) {
	requireGoTestPassZeroSkip(t, "./internal/managedha", "", 5*time.Minute)
}

// T2-R1-01
func TestManagedHAR1BoundaryConflictingSQLRequestID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, false)
	fx.readyAll(t, ctx)

	if _, err := fx.hosts[0].Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "r1-dup-schema",
		SQL:       "CREATE TABLE dup_test (v INTEGER) STRICT",
	}); err != nil {
		t.Fatal(err)
	}

	first, err := fx.hosts[0].Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "dup-id",
		SQL:       "INSERT INTO dup_test VALUES (1)",
	})
	if err != nil || first.Status != rhiza.MutationCommitted {
		t.Fatalf("first insert failed: %+v err=%v", first, err)
	}

	if _, err := fx.hosts[0].Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "dup-id",
		SQL:       "INSERT INTO dup_test VALUES (2)",
	}); !errors.Is(err, rhiza.ErrRequestConflict) {
		t.Fatalf("conflicting Execute err=%v, want ErrRequestConflict", err)
	}

	rows, err := fx.hosts[0].Query(ctx, rhiza.QueryRequest{SQL: "SELECT v FROM dup_test", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || !reflect.DeepEqual(rows.Rows, [][]any{{int64(1)}}) {
		t.Fatalf("expected [[1]], got %+v err=%v", rows, err)
	}

	requireGoTestPassZeroSkip(t, "./internal/managedha", "^TestDatabaseFingerprintTrackingAndConflictHandling$", 150*time.Second)
}

// T2-R1-02
func TestManagedHAR1BoundaryOversizedOrInvalidExecuteRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, false)
	fx.readyAll(t, ctx)

	tooLong := strings.Repeat("x", 128)
	invalidReqs := []rhiza.ExecuteRequest{
		{RequestID: "", SQL: "SELECT 1"},
		{RequestID: tooLong, SQL: "SELECT 1"},
		{RequestID: "empty-sql", SQL: ""},
	}
	for _, req := range invalidReqs {
		if _, err := fx.hosts[0].Execute(ctx, req); !errors.Is(err, rhiza.ErrInvalidRequest) {
			t.Fatalf("Execute(%+v) err=%v, want ErrInvalidRequest", req, err)
		}
		if _, err := fx.hosts[0].RecoverRequest(ctx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: req.RequestID}); !errors.Is(err, rhiza.ErrInvalidRequest) && req.SQL != "" {
			t.Fatalf("RecoverRequest(%q) err=%v, want ErrInvalidRequest", req.RequestID, err)
		}
	}

	requireGoTestPassZeroSkip(t, "./internal/managedha", "^TestDatabaseResolveExecuteValidation$|^TestNilAndZeroDatabaseMethodsFailClosed$", 150*time.Second)
}

// T2-R1-03
func TestManagedHAR1BoundaryClosedHostRejectsResolveAndStatus(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, false)
	fx.readyAll(t, ctx)

	h := fx.hosts[0]
	if err := h.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	fx.hosts[0] = nil

	if _, err := h.RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: "after-close"}); err == nil {
		t.Fatal("closed Host.RequestStatus unexpectedly succeeded")
	}
	if _, err := h.RecoverRequest(ctx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: "after-close"}); err == nil {
		t.Fatal("closed Host.RecoverRequest unexpectedly succeeded")
	}
}

// T2-R1-04
func TestManagedHAR1BoundaryS3StillUnavailableDuringResolve(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, false)
	fx.readyAll(t, ctx)

	if _, err := fx.hosts[0].Execute(ctx, rhiza.ExecuteRequest{
		RequestID: "r1-s3-outage-schema",
		SQL:       "CREATE TABLE s3_outage (v INTEGER) STRICT",
	}); err != nil {
		t.Fatal(err)
	}

	fx.s3.holdArchivePut.Store(true)
	reqCtx, cancelReq := context.WithCancel(ctx)
	var wg sync.WaitGroup
	t.Cleanup(func() {
		fx.s3.releaseArchivePut()
		cancelReq()
		wg.Wait()
	})

	req := rhiza.ExecuteRequest{RequestID: "r1-s3-still-down", SQL: "INSERT INTO s3_outage VALUES (42)"}
	done := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := fx.hosts[0].Execute(reqCtx, req)
		done <- err
	}()

	select {
	case <-fx.s3.archiveEntered:
	case err := <-done:
		t.Fatalf("Execute returned early: %v", err)
	case <-ctx.Done():
		t.Fatalf("archive gate timeout: %v", ctx.Err())
	}

	for {
		st, err := fx.hosts[0].RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: req.RequestID})
		if err == nil && st.Receipt != nil && st.Receipt.Status == rhiza.MutationCommitted {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("local commit timeout: %v", ctx.Err())
		case <-time.After(15 * time.Millisecond):
		}
	}

	fx.s3.unavailable.Store(true)
	cancelReq()
	if err := <-done; !errors.Is(err, rhiza.ErrCommitUnknown) {
		t.Fatalf("expected ErrCommitUnknown, got %v", err)
	}
	fx.s3.releaseArchivePut()

	// With S3 still unavailable, RecoverRequest must NOT synthesize durability confirmation.
	resolveCtx, cancelResolve := context.WithTimeout(ctx, 2*time.Second)
	defer cancelResolve()
	if _, err := fx.hosts[0].RecoverRequest(resolveCtx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: req.RequestID}); err == nil {
		t.Fatal("RecoverRequest succeeded while S3 remained unavailable")
	}

	fx.s3.unavailable.Store(false)
	recovered, err := fx.hosts[0].RecoverRequest(ctx, rhiza.RequestStatusRequest{Kind: "sql", RequestID: req.RequestID})
	if err != nil || recovered.SQL == nil || recovered.SQL.Status != rhiza.MutationCommitted {
		t.Fatalf("RecoverRequest after S3 restore failed: %+v err=%v", recovered, err)
	}
}

// T2-R1-05
func TestManagedHAR1BoundaryUnknownMigrationV49V52WithoutMarker(t *testing.T) {
	// Verify storage migrationRequestStatus works with non-*rhiza.DB (M1 generalization)
	// and preserves fail-closed unknown v49/v52 marker checks.
	requireGoTestPassZeroSkip(t, "./internal/storage", "Migration|ExecuteRecovery", 120*time.Second)
	requireGoTestPassZeroSkip(t, "./internal/managedha", "^TestHostStorageMigrateAndRequestStatus$", 150*time.Second)
}

// T2-R1-06
func TestManagedHAR1BoundaryRequestStatusWrongKindRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	fx := newManagedClusterFixture(t, managedProtocolAppendOnly, 3, false)
	fx.readyAll(t, ctx)

	for _, kind := range []string{"", "invalid"} {
		if _, err := fx.hosts[0].RecoverRequest(ctx, rhiza.RequestStatusRequest{Kind: kind, RequestID: "req-1"}); !errors.Is(err, network.ErrInvalidRequest) {
			t.Fatalf("RecoverRequest(kind=%q) err=%v, want network.ErrInvalidRequest", kind, err)
		}
		if _, err := fx.hosts[0].RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: kind, RequestID: "req-1"}); !errors.Is(err, network.ErrInvalidRequest) {
			t.Fatalf("RequestStatus(kind=%q) err=%v, want network.ErrInvalidRequest", kind, err)
		}
	}
	if _, err := fx.hosts[0].RecoverRequest(ctx, rhiza.RequestStatusRequest{Kind: "graph", RequestID: "req-1"}); !errors.Is(err, network.ErrInvalidRequest) {
		t.Fatalf("RecoverRequest(kind=%q) err=%v, want network.ErrInvalidRequest", "graph", err)
	}
	if _, err := fx.hosts[0].RequestStatus(ctx, rhiza.RequestStatusRequest{Kind: "graph", RequestID: "req-1"}); !errors.Is(err, rhiza.ErrNotReady) && !errors.Is(err, network.ErrInvalidRequest) {
		t.Fatalf("RequestStatus(kind=%q) err=%v, want rhiza.ErrNotReady or network.ErrInvalidRequest", "graph", err)
	}
}
