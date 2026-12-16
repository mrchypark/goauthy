package main

import "testing"

func TestOmitRows(t *testing.T) {
	for _, table := range []string{
		"browser_authorization_interactions",
		"browser_sessions",
		"browser_upstream_session_bindings",
		"dcr_registration_idempotency",
		"dpop_nonces",
		"email_outbox",
		"event_notification_deliveries",
		"identity_email_otp",
		"identity_email_otp_interactions",
		"identity_mfa_mod_token_factors",
		"identity_mfa_mod_tokens",
		"identity_password_reset_pow_challenges",
		"identity_password_reset_tokens",
		"identity_webauthn_ceremonies",
		"identity_webauthn_mfa_ceremonies",
		"identity_webauthn_mfa_proofs",
		"identity_webauthn_service_ceremony_purposes",
		"identity_webauthn_service_proof_purposes",
		"login_collection_sessions",
		"login_collection_webauthn_ceremonies",
		"oauth_access_tokens",
		"oauth_authorize_codes",
		"oauth_device_grants",
		"oauth_pkce_requests",
		"oauth_refresh_tokens",
		"oauth_token_requests",
		"oidc_backchannel_deliveries",
		"oidc_session_clients",
		"saas_authorization_requests",
		"saas_use_handoffs",
		"scim_user_outbox",
		"upstream_provider_transactions",
		"user_table_oidc_authorizations",
		"user_table_oidc_sessions",
	} {
		if !omitRows(table) {
			t.Errorf("omitRows(%q) = false, want true", table)
		}
	}

	for _, table := range []string{
		"dpop_replays",
		"identity_email_otp_rate_limits",
		"identity_email_otp_verification_limits",
		"identity_password_reset_pow_issuance_limits",
		"login_account_ip_failures",
		"login_account_locks",
		"login_ip_failures",
		"oauth_rate_limits",
		"upstream_logout_receipts",

		"api_keys",
		"audit_events",
		"dynamic_oauth_clients",
		"event_log",
		"goauthy_schema_migrations",
		"identity_users",
		"identity_webauthn_credentials",
		"kv_access",
		"kv_namespaces",
		"kv_values",
		"login_collection_definitions",
		"login_collection_users",
		"managed_oauth_clients",
		"oidc_signing_keys",
		"pam_directory_ids",
		"pam_group_ids",
		"rbac_groups",
		"rbac_roles",
		"rbac_user_groups",
		"rbac_user_roles",
		"saas_connection_credentials",
		"saas_providers",
		"saas_use_grants",
		"unknown_table",
	} {
		if omitRows(table) {
			t.Errorf("omitRows(%q) = true, want false", table)
		}
	}
}
