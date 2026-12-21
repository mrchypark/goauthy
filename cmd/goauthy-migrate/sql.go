package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

// applicationTables is the complete GoAuthy schema v127 allowlist. Engine
// tables, schema ledgers, and sqlite_sequence are deliberately absent.
var applicationTables = []string{
	"api_key_access", "api_key_mutation_guards", "api_keys", "audit_events",
	"auth_collection_connections", "auth_collection_definitions", "auth_provider_display_order", "auth_provider_logos", "auth_provider_runtime_versions", "auth_providers",
	"bootstrap_client_claim_scopes", "bootstrap_client_credentials_claims", "bootstrap_client_login_restrictions", "bootstrap_connection_policy", "brand_dark_logos", "branding_legacy_resolution",
	"browser_authorization_interactions", "browser_sessions", "browser_upstream_session_bindings", "cimd_client_documents", "claims_catalog", "client_favicons", "client_logos", "client_themes", "custom_scopes",
	"dcr_registration_idempotency", "dcr_software_statement_trust", "dpop_nonces", "dpop_replays", "dynamic_oauth_clients", "email_outbox", "event_log", "event_log_order", "event_notification_config_generation", "event_notification_deliveries", "event_notification_targets", "generated_api_key_bootstrap", "global_brand_logos", "global_brand_themes",
	"identity_authentication_modes", "identity_email_otp", "identity_email_otp_interactions", "identity_email_otp_rate_limits", "identity_email_otp_verification_limits", "identity_external_links", "identity_login_locations", "identity_login_revoke", "identity_mfa_mod_token_factors", "identity_mfa_mod_tokens", "identity_password_history", "identity_password_reset_pow_challenges", "identity_password_reset_pow_issuance_limits", "identity_password_reset_tokens", "identity_recovery_emails", "identity_user_profiles", "identity_users", "identity_webauthn_ceremonies", "identity_webauthn_credentials", "identity_webauthn_mfa_ceremonies", "identity_webauthn_mfa_proofs", "identity_webauthn_service_ceremony_purposes", "identity_webauthn_service_proof_purposes", "identity_webauthn_users", "ip_blacklist_entries",
	"kv_access", "kv_namespaces", "kv_values", "login_account_ip_failures", "login_account_locks", "login_collection_definitions", "login_collection_external_links", "login_collection_sessions", "login_collection_users", "login_collection_webauthn_ceremonies", "login_collection_webauthn_credentials", "login_collection_webauthn_users", "login_ip_failures", "login_timing", "managed_oauth_client_bootstrap", "managed_oauth_clients", "master_key_retirement_barrier", "master_key_retirement_generations", "master_key_retirement_members",
	"oauth_access_tokens", "oauth_authorize_codes", "oauth_consent_grants", "oauth_device_grants", "oauth_pkce_requests", "oauth_rate_limits", "oauth_refresh_tokens", "oauth_token_requests", "oidc_backchannel_deliveries", "oidc_session_clients", "oidc_signing_keys", "oidc_user_clients", "pam_directory_ids", "pam_group_ids", "passkey_cookie_key_retention", "rbac_groups", "rbac_principal_versions", "rbac_roles", "rbac_user_groups", "rbac_user_roles",
	"saas_authorization_requests", "saas_connection_credentials", "saas_providers", "saas_use_grants", "saas_use_handoffs", "scim_client_config", "scim_user_mappings", "scim_user_outbox", "scim_user_tombstone_providers", "scim_user_tombstones", "system_lockdown", "upstream_logout_receipts", "upstream_provider_transactions", "user_attribute_configs", "user_attribute_values", "user_table_oidc_authorizations", "user_table_oidc_sessions",
}

type sqlColumn struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type sqlTable struct {
	Name    string      `json:"name"`
	Columns []sqlColumn `json:"columns"`
}

type sqlManifest struct {
	Schema int        `json:"schema"`
	Tables []sqlTable `json:"tables"`
}

type sqlValue struct {
	Type  string          `json:"type"`
	Value json.RawMessage `json:"value"`
}

type sqlRow struct {
	Table  string     `json:"table"`
	Values []sqlValue `json:"values"`
}

func exportSQL(ctx context.Context, db *rhiza.DB, w io.Writer) error {
	tables, err := sqlTables(ctx, db)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(w)
	if err := encoder.Encode(sqlManifest{Schema: storage.SchemaVersion(), Tables: tables}); err != nil {
		return fmt.Errorf("write SQL manifest: %w", err)
	}
	for _, table := range tables {
		query := "SELECT " + quotedColumns(table.Columns) + " FROM " + quoteIdentifier(table.Name) + " ORDER BY " + quotedColumns(table.Columns)
		result, err := db.Query(ctx, rhiza.QueryRequest{SQL: query, Consistency: rhiza.ConsistencyLinearizable})
		if err != nil {
			return fmt.Errorf("export %s: %w", table.Name, err)
		}
		if !equalStrings(result.Columns, columnNames(table.Columns)) {
			return fmt.Errorf("export %s: unexpected columns", table.Name)
		}
		for _, values := range result.Rows {
			row, err := makeSQLRow(table, values)
			if err != nil {
				return err
			}
			if err := encoder.Encode(row); err != nil {
				return fmt.Errorf("write SQL row: %w", err)
			}
		}
	}
	return nil
}

func importSQL(ctx context.Context, db *rhiza.DB, r io.Reader) error {
	tables, err := sqlTables(ctx, db)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bufio.NewReader(r))
	manifest, err := decodeManifest(decoder)
	if err != nil {
		return err
	}
	if !equalManifest(manifest, sqlManifest{Schema: storage.SchemaVersion(), Tables: tables}) {
		return errors.New("SQL manifest does not match schema 127")
	}
	positions := make(map[string]int, len(tables))
	for i, table := range tables {
		positions[table.Name] = i
	}
	// Only importSQL on a new, offline target may replace migration seeds.
	for _, name := range []string{"kv_namespaces", "claims_catalog", "event_notification_config_generation", "login_collection_definitions"} {
		if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "logical-clear-seed-" + name, SQL: "DELETE FROM " + quoteIdentifier(name)}); err != nil {
			return fmt.Errorf("clear migration seed %s: %w", name, err)
		}
	}
	var generation int64
	last := -1
	for {
		row, ok, err := decodeRow(decoder)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		position, found := positions[row.Table]
		if !found || position < last {
			return errors.New("SQL rows are not in manifest order")
		}
		// The insert trigger allocates new event sequences. Restore the
		// exported sequence values (including gaps) after all event rows.
		if row.Table == "event_log_order" && position != last {
			if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: "logical-clear-generated-order", SQL: "DELETE FROM event_log_order"}); err != nil {
				return err
			}
		}
		last = position
		table := tables[position]
		args, err := rowArgs(table, row)
		if err != nil {
			return err
		}
		payload, err := json.Marshal(row)
		if err != nil {
			return fmt.Errorf("encode SQL row identity: %w", err)
		}
		digest := sha256.Sum256(payload)
		requestID := hex.EncodeToString(digest[:])
		insert := rhiza.SQLStatement{SQL: "INSERT INTO " + quoteIdentifier(table.Name) + " (" + quotedColumns(table.Columns) + ") VALUES (" + placeholders(len(args)) + ")", Args: args}
		statements := []rhiza.SQLStatement{insert}
		switch table.Name {
		case "event_notification_config_generation":
			generation, _ = args[1].(int64)
		case "event_notification_targets":
			// Retired destinations can retain a prior generation. Replay that
			// generation and restore the current fence within the same transaction.
			previous, _ := args[3].(int64)
			if previous != generation {
				if args[2] != int64(0) || previous < 1 || previous > generation {
					return errors.New("invalid notification generation")
				}
				const update = "UPDATE event_notification_config_generation SET generation=? WHERE config_id=1"
				statements = []rhiza.SQLStatement{{SQL: update, Args: []any{previous}}, insert, {SQL: update, Args: []any{generation}}}
			}
		}
		if _, err := storage.Execute(ctx, db, rhiza.ExecuteRequest{RequestID: requestID, Statements: statements}); err != nil {
			return fmt.Errorf("import %s: %w", table.Name, err)
		}
	}
}

func verifySQL(ctx context.Context, db *rhiza.DB, r io.Reader) error {
	expected, actual := sha256.New(), sha256.New()
	if err := exportSQL(ctx, db, expected); err != nil {
		return err
	}
	_, err := io.Copy(actual, r)
	if err != nil {
		return fmt.Errorf("read SQL export: %w", err)
	}
	if !bytes.Equal(actual.Sum(nil), expected.Sum(nil)) {
		return errors.New("SQL export does not exactly match database")
	}
	return nil
}

func sqlTables(ctx context.Context, db *rhiza.DB) ([]sqlTable, error) {
	allowed := make(map[string]bool, len(applicationTables))
	for _, table := range applicationTables {
		allowed[table] = true
	}
	if len(allowed) != len(applicationTables) {
		return nil, errors.New("duplicate application table")
	}
	tables := make(map[string]sqlTable, len(applicationTables))
	for _, name := range applicationTables {
		if omitRows(name) {
			continue
		}
		result, err := db.Query(ctx, rhiza.QueryRequest{SQL: "PRAGMA table_info(" + quoteIdentifier(name) + ")", Consistency: rhiza.ConsistencyLinearizable})
		if err != nil || len(result.Rows) == 0 {
			return nil, fmt.Errorf("required application table %s is unavailable", name)
		}
		columns := make([]sqlColumn, 0, len(result.Rows))
		for _, row := range result.Rows {
			if len(row) != 6 {
				return nil, fmt.Errorf("invalid schema metadata for %s", name)
			}
			column, ok := row[1].(string)
			typ, typeOK := row[2].(string)
			if !ok || !typeOK || !validIdentifier(column) || !validSQLType(typ) {
				return nil, fmt.Errorf("invalid schema metadata for %s", name)
			}
			columns = append(columns, sqlColumn{Name: column, Type: typ})
		}
		tables[name] = sqlTable{Name: name, Columns: columns}
	}
	return orderSQLTables(ctx, db, tables)
}

func orderSQLTables(ctx context.Context, db *rhiza.DB, tables map[string]sqlTable) ([]sqlTable, error) {
	dependencies := make(map[string]map[string]bool, len(tables))
	for name := range tables {
		dependencies[name] = map[string]bool{}
		result, err := db.Query(ctx, rhiza.QueryRequest{SQL: "PRAGMA foreign_key_list(" + quoteIdentifier(name) + ")", Consistency: rhiza.ConsistencyLinearizable})
		if err != nil {
			return nil, fmt.Errorf("read foreign keys for %s: %w", name, err)
		}
		for _, row := range result.Rows {
			if len(row) < 3 {
				return nil, fmt.Errorf("invalid foreign key metadata for %s", name)
			}
			parent, ok := row[2].(string)
			if !ok {
				return nil, fmt.Errorf("invalid foreign key metadata for %s", name)
			}
			if _, found := tables[parent]; found && parent != name {
				dependencies[name][parent] = true
			}
		}
	}
	dependencies["event_log_order"]["event_log"] = true
	dependencies["event_notification_targets"]["event_notification_config_generation"] = true
	dependencies["event_notification_targets"]["event_log"] = true
	ordered := make([]sqlTable, 0, len(tables))
	for len(dependencies) != 0 {
		ready := make([]string, 0)
		for name, parents := range dependencies {
			if len(parents) == 0 {
				ready = append(ready, name)
			}
		}
		if len(ready) == 0 {
			return nil, errors.New("application schema has cyclic foreign keys")
		}
		sort.Strings(ready)
		for _, name := range ready {
			ordered = append(ordered, tables[name])
			delete(dependencies, name)
		}
		for _, parents := range dependencies {
			for _, name := range ready {
				delete(parents, name)
			}
		}
	}
	return ordered, nil
}

func makeSQLRow(table sqlTable, values []any) (sqlRow, error) {
	if len(values) != len(table.Columns) {
		return sqlRow{}, fmt.Errorf("export %s: unexpected value count", table.Name)
	}
	row := sqlRow{Table: table.Name, Values: make([]sqlValue, len(values))}
	for i, value := range values {
		encoded, err := encodeValue(table.Columns[i].Type, value)
		if err != nil {
			return sqlRow{}, fmt.Errorf("export %s.%s: %w", table.Name, table.Columns[i].Name, err)
		}
		row.Values[i] = encoded
	}
	return row, nil
}

func encodeValue(typ string, value any) (sqlValue, error) {
	if value == nil {
		return sqlValue{Type: "null", Value: json.RawMessage("null")}, nil
	}
	switch typ {
	case "INTEGER":
		v, ok := value.(int64)
		if !ok {
			return sqlValue{}, errors.New("expected integer")
		}
		return rawValue("integer", v)
	case "REAL":
		v, ok := value.(float64)
		if !ok || math.IsNaN(v) || math.IsInf(v, 0) {
			return sqlValue{}, errors.New("expected finite real")
		}
		return rawValue("real", v)
	case "TEXT":
		v, ok := value.(string)
		if !ok {
			return sqlValue{}, errors.New("expected text")
		}
		return rawValue("text", v)
	case "BLOB":
		v, ok := value.([]byte)
		if !ok {
			return sqlValue{}, errors.New("expected blob")
		}
		return rawValue("blob", base64.StdEncoding.EncodeToString(v))
	default:
		return sqlValue{}, errors.New("unsupported SQL type")
	}
}

func rawValue(typ string, value any) (sqlValue, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return sqlValue{}, err
	}
	return sqlValue{Type: typ, Value: raw}, nil
}

func rowArgs(table sqlTable, row sqlRow) ([]any, error) {
	if len(row.Values) != len(table.Columns) {
		return nil, fmt.Errorf("import %s: unexpected value count", table.Name)
	}
	args := make([]any, len(row.Values))
	for i, value := range row.Values {
		decoded, err := decodeValue(table.Columns[i].Type, value)
		if err != nil {
			return nil, fmt.Errorf("import %s.%s: %w", table.Name, table.Columns[i].Name, err)
		}
		args[i] = decoded
	}
	return args, nil
}

func decodeValue(columnType string, value sqlValue) (any, error) {
	if value.Type == "null" {
		if string(value.Value) != "null" {
			return nil, errors.New("invalid null")
		}
		return nil, nil
	}
	if columnType == "INTEGER" && value.Type == "integer" {
		var v int64
		if err := decodeStrict(value.Value, &v); err != nil {
			return nil, errors.New("invalid integer")
		}
		return v, nil
	}
	if columnType == "REAL" && value.Type == "real" {
		var v float64
		if err := decodeStrict(value.Value, &v); err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, errors.New("invalid real")
		}
		return v, nil
	}
	if columnType == "TEXT" && value.Type == "text" {
		var v string
		if err := decodeStrict(value.Value, &v); err != nil {
			return nil, errors.New("invalid text")
		}
		return v, nil
	}
	if columnType == "BLOB" && value.Type == "blob" {
		var v string
		if err := decodeStrict(value.Value, &v); err != nil {
			return nil, errors.New("invalid blob")
		}
		decoded, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return nil, errors.New("invalid blob")
		}
		return decoded, nil
	}
	return nil, errors.New("value type does not match column")
}

func decodeManifest(decoder *json.Decoder) (sqlManifest, error) {
	var raw json.RawMessage
	if err := decoder.Decode(&raw); err != nil {
		return sqlManifest{}, fmt.Errorf("read SQL manifest: %w", err)
	}
	var manifest sqlManifest
	if err := decodeStrict(raw, &manifest); err != nil {
		return sqlManifest{}, errors.New("invalid SQL manifest")
	}
	return manifest, nil
}

func decodeRow(decoder *json.Decoder) (sqlRow, bool, error) {
	var raw json.RawMessage
	if err := decoder.Decode(&raw); err == io.EOF {
		return sqlRow{}, false, nil
	} else if err != nil {
		return sqlRow{}, false, fmt.Errorf("read SQL row: %w", err)
	}
	var row sqlRow
	if err := decodeStrict(raw, &row); err != nil {
		return sqlRow{}, false, errors.New("invalid SQL row")
	}
	return row, true, nil
}

func decodeStrict(raw []byte, dst any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

func equalManifest(a, b sqlManifest) bool {
	if a.Schema != b.Schema || len(a.Tables) != len(b.Tables) {
		return false
	}
	for i := range a.Tables {
		if a.Tables[i].Name != b.Tables[i].Name || len(a.Tables[i].Columns) != len(b.Tables[i].Columns) {
			return false
		}
		for j := range a.Tables[i].Columns {
			if a.Tables[i].Columns[j] != b.Tables[i].Columns[j] {
				return false
			}
		}
	}
	return true
}

func quotedColumns(columns []sqlColumn) string {
	names := columnNames(columns)
	for i := range names {
		names[i] = quoteIdentifier(names[i])
	}
	return strings.Join(names, ",")
}
func columnNames(columns []sqlColumn) []string {
	names := make([]string, len(columns))
	for i := range columns {
		names[i] = columns[i].Name
	}
	return names
}
func placeholders(n int) string          { return strings.TrimRight(strings.Repeat("?,", n), ",") }
func quoteIdentifier(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }
func validIdentifier(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}
func validSQLType(typ string) bool {
	return typ == "INTEGER" || typ == "REAL" || typ == "TEXT" || typ == "BLOB"
}
func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
