package logincollection

import "encoding/json"

// Bind validation to the schema and policy that were read, including when a
// deleted table ID is recreated with revision one.
func definitionSnapshotGuard(d Definition) (string, []any) {
	fields, _ := json.Marshal(d.Fields)
	methods, _ := json.Marshal(d.AuthMethods)
	providers, _ := json.Marshal(d.ProviderIDs)
	return "revision=? AND identifier=? AND fields_json=? AND auth_methods_json=? AND provider_ids_json=? AND registration_enabled=? AND oidc_enabled=?", []any{d.Revision, d.Identifier, string(fields), string(methods), string(providers), boolInt(d.RegistrationEnabled), boolInt(d.OIDCEnabled)}
}
