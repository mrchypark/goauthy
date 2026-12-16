package main

// omitRows reports whether an existing schema-v127 table contains state that
// must not survive a migration. The migration keeps the table definitions.
//
// Tables in this set hold credentials, expiring protocol state, or queued side
// effects. Tables not listed here are retained by default so that durable
// identity, authorization, signing-key, and application data is not lost.
func omitRows(table string) bool {
	_, ok := transientTables[table]
	return ok
}

var transientTables = map[string]struct{}{
	"browser_authorization_interactions":          {},
	"browser_sessions":                            {},
	"browser_upstream_session_bindings":           {},
	"dcr_registration_idempotency":                {},
	"dpop_nonces":                                 {},
	"email_outbox":                                {},
	"event_notification_deliveries":               {},
	"identity_email_otp":                          {},
	"identity_email_otp_interactions":             {},
	"identity_mfa_mod_token_factors":              {},
	"identity_mfa_mod_tokens":                     {},
	"identity_password_reset_pow_challenges":      {},
	"identity_password_reset_tokens":              {},
	"identity_webauthn_ceremonies":                {},
	"identity_webauthn_mfa_ceremonies":            {},
	"identity_webauthn_mfa_proofs":                {},
	"identity_webauthn_service_ceremony_purposes": {},
	"identity_webauthn_service_proof_purposes":    {},
	"login_collection_sessions":                   {},
	"login_collection_webauthn_ceremonies":        {},
	"oauth_access_tokens":                         {},
	"oauth_authorize_codes":                       {},
	"oauth_device_grants":                         {},
	"oauth_pkce_requests":                         {},
	"oauth_refresh_tokens":                        {},
	"oauth_token_requests":                        {},
	"oidc_backchannel_deliveries":                 {},
	"oidc_session_clients":                        {},
	"saas_authorization_requests":                 {},
	"saas_use_handoffs":                           {},
	"scim_user_outbox":                            {},
	"upstream_provider_transactions":              {},
	"user_table_oidc_authorizations":              {},
	"user_table_oidc_sessions":                    {},
}
