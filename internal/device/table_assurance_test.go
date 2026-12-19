package device

import (
	"context"
	"testing"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

type tableApprovalFixture struct {
	userCode, deviceCode, source, proof string
	now                                 time.Time
}

func seedTableApprovalFixture(t *testing.T, ctx context.Context, store *Store, db *rhiza.DB) tableApprovalFixture {
	t.Helper()
	now := time.UnixMilli(1_700_000_000_000).UTC()
	source, proof := digest("table-source"), digest("table-proof")
	_, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "table-assurance-fixture", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO managed_oauth_clients(id,generation,revision,enabled,deleted,metadata_json,force_mfa) VALUES('table-client','generation',1,1,0,'{"user_table_id":"members"}',1)`},
		{SQL: `INSERT INTO login_collection_definitions(id,name,identifier,registration_enabled,auth_methods_json,fields_json,revision,enabled,created_at_unix_ms,updated_at_unix_ms,force_mfa) VALUES('members','Members','email',0,'["password"]','[]',1,1,?,?,1)`, Args: []any{now.UnixMilli(), now.UnixMilli()}},
		{SQL: `INSERT INTO login_collection_users(id,collection_id,identifier,password_phc,fields_json,disabled,created_at_unix_ms,updated_at_unix_ms) VALUES('account','members','account@example.test','x','{}',0,?,?)`, Args: []any{now.UnixMilli(), now.UnixMilli()}},
		{SQL: `INSERT INTO login_collection_sessions(token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method) VALUES(?,'members','account',?,?, 'password')`, Args: []any{source, now.UnixMilli(), now.Add(time.Hour).UnixMilli()}},
		{SQL: `INSERT INTO login_collection_mfa_lifecycle(collection_id,user_id,epoch,ever_enrolled,updated_at_unix_ms) VALUES('members','account',1,1,?)`, Args: []any{now.UnixMilli()}},
		{SQL: `INSERT INTO login_collection_mfa_evidence(proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,verified_at_unix_ms,expires_at_unix_ms,mfa_epoch,source) VALUES(?,'members','account',?,'table-client','device_approve',1,?,?,1,'webauthn')`, Args: []any{proof, source, now.UnixMilli(), now.Add(time.Minute).UnixMilli()}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	grant, err := store.CreateWithBinding(ctx, "table-client", []string{"goauthy.read"}, ClientBinding{ID: "table-client", Generation: "generation", Revision: 1, UserTableID: "members"}, now)
	if err != nil {
		t.Fatal(err)
	}
	return tableApprovalFixture{userCode: grant.UserCode, deviceCode: grant.DeviceCode, source: source, proof: proof, now: now}
}

func tableSessionGuard(source string, now time.Time) func() (string, []any) {
	return func() (string, []any) {
		return "EXISTS(SELECT 1 FROM login_collection_sessions WHERE token_digest=? AND revoked_at_unix_ms IS NULL AND expires_at_unix_ms>?)", []any{source, now.UnixMilli()}
	}
}

func TestTableApprovalCapturesMFASessionForDelayedPoll(t *testing.T) {
	t.Parallel()
	ctx, store, db := testStore(t)
	fixture := seedTableApprovalFixture(t, ctx, store, db)
	approvedAt := fixture.now.Add(time.Second)
	if err := store.ApproveUserTableWithMFAAndSessionGuard(ctx, fixture.userCode, "ut:members:account", "members", fixture.source, true, tableSessionGuard(fixture.source, approvedAt), approvedAt); err != nil {
		t.Fatal(err)
	}
	result, err := store.Poll(ctx, fixture.deviceCode, "table-client", fixture.now.Add(6*time.Minute))
	if err != nil || result.Status != StatusClaimed || len(result.TableOIDCSessionID) != 43 || result.SourceSessionDigest != fixture.source {
		t.Fatalf("delayed claim=%+v err=%v", result, err)
	}
	row, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT source_session_digest,mfa_proof_digest,mfa_purpose,authenticated_at_unix_ms FROM user_table_oidc_sessions WHERE sid=?`, Args: []any{result.TableOIDCSessionID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(row.Rows) != 1 || len(row.Rows[0]) != 4 || row.Rows[0][0] != fixture.source || row.Rows[0][1] != fixture.proof || row.Rows[0][2] != "device_approve" || row.Rows[0][3] != fixture.now.UnixMilli() {
		t.Fatalf("captured session=%v err=%v", row.Rows, err)
	}
}

func TestTableApprovalEpochResetCannotReviveWithNewProof(t *testing.T) {
	t.Parallel()
	ctx, store, db := testStore(t)
	fixture := seedTableApprovalFixture(t, ctx, store, db)
	approvedAt := fixture.now.Add(time.Second)
	if err := store.ApproveUserTableWithMFAAndSessionGuard(ctx, fixture.userCode, "ut:members:account", "members", fixture.source, true, tableSessionGuard(fixture.source, approvedAt), approvedAt); err != nil {
		t.Fatal(err)
	}
	newProof := digest("new-table-proof")
	_, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "table-assurance-reset", Statements: []rhiza.SQLStatement{
		{SQL: "UPDATE login_collection_mfa_lifecycle SET epoch=2 WHERE collection_id='members' AND user_id='account'"},
		{SQL: `INSERT INTO login_collection_mfa_evidence(proof_digest,collection_id,user_id,session_digest,client_id,purpose,policy_revision,verified_at_unix_ms,expires_at_unix_ms,mfa_epoch,source) VALUES(?,'members','account',?,'table-client','device_approve',1,?,?,2,'webauthn')`, Args: []any{newProof, fixture.source, approvedAt.UnixMilli(), fixture.now.Add(time.Hour).UnixMilli()}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := store.Poll(ctx, fixture.deviceCode, "table-client", approvedAt.Add(time.Second))
	if err != nil || result.Status != StatusExpired {
		t.Fatalf("revived result=%+v err=%v", result, err)
	}
}

func TestTableApprovalRollsBackWhenCommitGuardFails(t *testing.T) {
	t.Parallel()
	ctx, store, db := testStore(t)
	fixture := seedTableApprovalFixture(t, ctx, store, db)
	err := store.ApproveUserTableWithMFAAndSessionGuard(ctx, fixture.userCode, "ut:members:account", "members", fixture.source, true, func() (string, []any) { return "0", nil }, fixture.now.Add(time.Second))
	if err == nil {
		t.Fatalf("approval error=%v", err)
	}
	grant, err := db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT state,table_oidc_session_id FROM oauth_device_grants", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(grant.Rows) != 1 || grant.Rows[0][0] != "pending" || grant.Rows[0][1] != nil {
		t.Fatalf("grant=%v err=%v", grant.Rows, err)
	}
	sessions, err := db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT sid FROM user_table_oidc_sessions", Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(sessions.Rows) != 0 {
		t.Fatalf("sessions=%v err=%v", sessions.Rows, err)
	}
}
