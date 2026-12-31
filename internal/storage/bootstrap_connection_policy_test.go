package storage

import (
	"reflect"
	"strings"
	"testing"

	"github.com/mrchypark/rhiza"
)

func TestMigrationV113PreservesExistingClients(t *testing.T) {
	ctx := t.Context()
	db, err := rhiza.Open(ctx, rhiza.Config{NodeID: "bootstrap-policy-migration", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	_, err = Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "bootstrap-policy-v112-fixture", Statements: []rhiza.SQLStatement{
		{SQL: `CREATE TABLE goauthy_schema_migrations(version INTEGER PRIMARY KEY) STRICT`},
		{SQL: `INSERT INTO goauthy_schema_migrations VALUES(112)`},
		{SQL: `CREATE TABLE managed_oauth_clients(id TEXT PRIMARY KEY,generation TEXT,revision INTEGER,enabled INTEGER,deleted INTEGER,metadata_json TEXT,secret_hash BLOB,secret_envelope BLOB) STRICT`},
		{SQL: `INSERT INTO managed_oauth_clients VALUES('existing','original',7,1,0,'{}',NULL,NULL)`},
		{SQL: `CREATE TABLE managed_oauth_client_bootstrap(singleton INTEGER PRIMARY KEY,id TEXT) STRICT`},
		{SQL: `CREATE TABLE dynamic_oauth_clients(client_id TEXT PRIMARY KEY) STRICT`},
		{SQL: `CREATE TABLE bootstrap_client_claim_scopes(client_id TEXT PRIMARY KEY,allowed_scopes_json TEXT,revision INTEGER) STRICT`},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := migrateBootstrapConnectionPolicy(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	q, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT generation,revision FROM connection_client_policies WHERE id='existing'`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(q.Rows) != 1 || q.Rows[0][0] != "original" || q.Rows[0][1] != int64(7) {
		t.Fatalf("managed client changed: %v %v", q.Rows, err)
	}
	q, err = db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT COUNT(*) FROM bootstrap_connection_policy`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || q.Rows[0][0] != int64(0) {
		t.Fatal("migration implicitly pinned bootstrap")
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("schema 113 alone must not satisfy schema 114 readiness")
	}
	if _, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "branding-v113-fixture", Statements: []rhiza.SQLStatement{
		{SQL: `INSERT INTO bootstrap_connection_policy VALUES(1,'existing',?, 'original-pin','{}')`, Args: []any{strings.Repeat("a", 64)}},
		{SQL: `CREATE TABLE client_themes(client_id TEXT PRIMARY KEY,document_json TEXT) STRICT`},
		{SQL: `INSERT INTO client_themes VALUES('goauthy','{"brand":"legacy"}')`},
		{SQL: `CREATE TABLE client_logos(client_id TEXT PRIMARY KEY,data BLOB) STRICT`},
		{SQL: `INSERT INTO client_logos VALUES('goauthy',?)`, Args: []any{[]byte{1, 2, 3}}},
	}}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := migrateGlobalBranding(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	q, err = db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT (SELECT generation FROM bootstrap_connection_policy), (SELECT document_json FROM client_themes WHERE client_id='goauthy'), (SELECT hex(data) FROM client_logos WHERE client_id='goauthy'), (SELECT COUNT(*) FROM global_brand_themes), (SELECT COUNT(*) FROM global_brand_logos), (SELECT COUNT(*) FROM branding_legacy_resolution), (SELECT COUNT(*) FROM goauthy_schema_migrations WHERE version IN (113,114,115))`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(q.Rows) != 1 || !reflect.DeepEqual(q.Rows[0], []any{"original-pin", `{"brand":"legacy"}`, "010203", int64(0), int64(0), int64(0), int64(2)}) {
		t.Fatalf("v114 state changed bootstrap or claimed legacy rows: %v %v", q.Rows, err)
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v114 state must not satisfy v115 readiness")
	}
	for range 2 {
		if err := migrateOTPVerificationLimits(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	q, err = db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT (SELECT COUNT(*) FROM identity_email_otp_verification_limits), (SELECT COUNT(*) FROM goauthy_schema_migrations WHERE version IN (113,114,115))`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(q.Rows) != 1 || !reflect.DeepEqual(q.Rows[0], []any{int64(0), int64(3)}) {
		t.Fatalf("v115 migration state=%v err=%v", q.Rows, err)
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v115 state must not satisfy v116 readiness")
	}
	if _, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "v116-cred-table-fixture", Statements: []rhiza.SQLStatement{
		{SQL: `CREATE TABLE IF NOT EXISTS saas_connection_credentials(connection_id TEXT PRIMARY KEY NOT NULL, state TEXT NOT NULL, refresh_claim TEXT) STRICT`},
	}}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := migrateRefreshClaimLease(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v116 state must not satisfy v117 readiness")
	}
	for range 2 {
		if err := migrateAuthProviderDisplayOrder(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v117 state must not satisfy v118 readiness")
	}
	for range 2 {
		if err := migrateConsentGrants(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v118 state must not satisfy v119 readiness")
	}
	for range 2 {
		if err := migrateDiscoverableCeremonies(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v119 state must not satisfy v120 readiness")
	}
	for range 2 {
		if err := migratePAMDirectoryIDs(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v120 state must not satisfy v121 readiness")
	}
	for range 2 {
		if err := migrateLoginCollections(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v121 state must not satisfy v122 readiness")
	}
	for range 2 {
		if err := migrateLoginCollectionProviders(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v122 state must not satisfy v123 readiness")
	}
	const digest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if _, err := Execute(ctx, db, rhiza.ExecuteRequest{
		RequestID: "test-v122-user-table-session",
		SQL:       "INSERT INTO login_collection_sessions(token_digest,collection_id,user_id,created_at_unix_ms,expires_at_unix_ms,auth_method,revoked_at_unix_ms) VALUES(?,?,?,?,?,?,?)",
		Args:      []any{digest, "legacy", "legacy-user", int64(1), int64(10), "provider", int64(2)},
	}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := migrateLoginCollectionWebAuthn(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	result, err := db.Query(ctx, rhiza.QueryRequest{
		SQL:  "SELECT auth_method,revoked_at_unix_ms FROM login_collection_sessions WHERE token_digest=?",
		Args: []any{digest}, Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil || len(result.Rows) != 1 || result.Rows[0][0] != "provider" || result.Rows[0][1] != int64(2) {
		t.Fatalf("v122 session was not preserved: %v, %v", result.Rows, err)
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v123 state must not satisfy v124 readiness")
	}
	for range 2 {
		if err := migrateLoginCollectionCredentialProofs(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v124 state must not satisfy v125 readiness")
	}
	for range 2 {
		if err := migrateLoginCollectionOIDC(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v125 state must not satisfy v126 readiness")
	}
	for range 2 {
		if err := migrateUserTableOIDCSessionSources(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v126 state must not satisfy v127 readiness")
	}
	for range 2 {
		if err := migrateUserTableOIDCAuthentication(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v127 state must not satisfy current readiness")
	}
	for range 2 {
		if err := migrateSchemaV128(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v128 state must not satisfy current readiness")
	}
	for range 2 {
		if err := MigrateUserTableMFASchema(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v129 state must not satisfy current readiness")
	}
	// This reduced v112 fixture did not need device grants before v130.
	// Install their original schema before testing the later ALTER migrations.
	if err := migrateSchemaV10(ctx, db); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := migrateSchemaV130(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v130 state must not satisfy current readiness")
	}
	for range 2 {
		if err := MigrateUserTableMFALifecycleSchema(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v131 state must not satisfy current readiness")
	}
	for range 2 {
		if err := MigrateUserTableMFAProviderTrustSchema(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v132 state must not satisfy current readiness")
	}
	for range 2 {
		if err := MigrateUserTableOIDCAssuranceSchema(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v133 state must not satisfy current readiness")
	}
	for range 2 {
		if err := MigrateUserTableDirectMFASessionSchema(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v134 state must not satisfy current readiness")
	}
	for range 2 {
		if err := MigrateUserTableDeviceAssuranceSchema(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v135 state must not satisfy current readiness")
	}
	for range 2 {
		if err := MigrateTOTPSchema(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v136 state must not satisfy current readiness")
	}
	for range 2 {
		if err := MigrateBrandDarkLogosSchema(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v137 state must not satisfy current readiness")
	}
	for range 2 {
		if err := migrateSchemaV138(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v138 state must not satisfy current readiness")
	}
	// The reduced v112 fixture omits the use grant tables. Restore their
	// original migrations and a refresh-enabled grant before the v139 ALTER.
	if err := migrateSchemaV76(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := migrateSchemaV78(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := migrateSchemaV82(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err := Execute(ctx, db, rhiza.ExecuteRequest{
		RequestID: "test-v138-grant",
		SQL: `INSERT INTO saas_use_grants(id,owner_subject,collection_id,connection_id,consumer_client_id,mode,purpose,resource,generation,consumer_generation,provider_id,connector_digest,provider_revision,expires_at_unix_ms,allow_refresh)
			VALUES('legacy','owner','collection','connection','existing','credential_delivery','sync','https://example.org','gen','original','provider','',1,10000,1)`,
	}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := migrateSchemaV139(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	result, err = db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT allow_refresh,allow_workload FROM saas_use_grants WHERE id='legacy'`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 1 || result.Rows[0][0] != int64(1) || result.Rows[0][1] != int64(0) {
		t.Fatalf("existing grant permissions changed: %v, %v", result.Rows, err)
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v139 state must not satisfy current readiness")
	}
	for range 2 {
		if err := migrateSchemaV140(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err == nil {
		t.Fatal("v140 state must not satisfy current readiness")
	}
	if err := migrateSchemaV13(ctx, db); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := migrateSchemaV141(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	if err := Ready(ctx, db); err != nil {
		t.Fatal(err)
	}
}
