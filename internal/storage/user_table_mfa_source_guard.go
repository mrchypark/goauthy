package storage

// UserTableMFASourceGuard validates the origin of a stored MFA event using the
// aliases e (evidence) and d (definition) in the shared evidence queries.
// Upstream evidence requires current table trust and the immutable, non-secret
// provider configuration snapshot captured during signed ID-token validation.
func UserTableMFASourceGuard() string {
	return `(e.source IN ('webauthn','totp') OR (
		e.source='upstream_provider'
		AND e.provider_id IS NOT NULL
		AND e.provider_snapshot_json IS NOT NULL
		AND json_valid(e.provider_snapshot_json)
		AND json_type(e.provider_snapshot_json)='object'
		AND json_extract(e.provider_snapshot_json,'$.provider_id')=e.provider_id
		AND json_type(e.provider_snapshot_json,'$.provider_source')='text'
		AND json_type(e.provider_snapshot_json,'$.runtime_version')='text'
		AND json_type(e.provider_snapshot_json,'$.issuer')='text'
		AND length(json_extract(e.provider_snapshot_json,'$.issuer'))>0
		AND json_type(e.provider_snapshot_json,'$.client_id')='text'
		AND length(json_extract(e.provider_snapshot_json,'$.client_id'))>0
		AND json_type(e.provider_snapshot_json,'$.mfa_claim_path')='text'
		AND length(json_extract(e.provider_snapshot_json,'$.mfa_claim_path'))>0
		AND json_type(e.provider_snapshot_json,'$.mfa_claim_value')='text'
		AND EXISTS(SELECT 1 FROM json_each(d.trusted_mfa_provider_ids_json) trusted WHERE trusted.value=e.provider_id)
		AND (
			json_extract(e.provider_snapshot_json,'$.provider_source')<>'registry'
			OR EXISTS(SELECT 1 FROM auth_providers p
				JOIN auth_provider_runtime_versions runtime ON runtime.provider_id=p.id
				WHERE p.id=e.provider_id AND p.enabled=1
				AND runtime.version=json_extract(e.provider_snapshot_json,'$.runtime_version')
				AND p.issuer=json_extract(e.provider_snapshot_json,'$.issuer')
				AND p.client_id=json_extract(e.provider_snapshot_json,'$.client_id')
				AND COALESCE(p.mfa_claim_path,'')=json_extract(e.provider_snapshot_json,'$.mfa_claim_path')
				AND COALESCE(p.mfa_claim_value,'')=json_extract(e.provider_snapshot_json,'$.mfa_claim_value')
			)
		)
	))`
}
