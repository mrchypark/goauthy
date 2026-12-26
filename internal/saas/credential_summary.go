package saas

import (
	"context"

	"github.com/mrchypark/rhiza"
)

// CredentialSummary is a secret-free status view of a user connection's
// credential readiness for external apps and CLIs.
type CredentialSummary struct {
	AuthMethod        string `json:"auth_method,omitempty"`
	CredentialState   string `json:"credential_state,omitempty"`
	CredentialVersion int64  `json:"credential_version,omitempty"`
}

func summarizeCredentialRow(authMethod string, rawState any, rawVersion any) CredentialSummary {
	summary := CredentialSummary{AuthMethod: authMethod, CredentialState: "draft"}
	state, _ := rawState.(string)
	version, _ := rawVersion.(int64)
	switch state {
	case "ready", "refreshing":
		summary.CredentialState = "ready"
		summary.CredentialVersion = version
	case "revoked":
		summary.CredentialState = "revoked"
		summary.CredentialVersion = version
	case "uncertain":
		summary.CredentialState = "uncertain"
		summary.CredentialVersion = version
	}
	return summary
}

// ConnectionCredentialSummary returns the secret-free credential state for one
// owner-bound connection inside the caller's authority predicate.
func (s *CredentialStore) ConnectionCredentialSummary(ctx context.Context, owner, collectionID, connectionID string, authority func() (string, []any)) (CredentialSummary, bool, error) {
	if ctx == nil || s == nil || s.db == nil || !validText(owner) || !validText(collectionID) || !validText(connectionID) {
		return CredentialSummary{}, false, nil
	}
	g, ga, err := authorityGuard(authority)
	if err != nil {
		return CredentialSummary{}, false, err
	}
	args := append([]any{connectionID, owner, collectionID, s.now()}, ga...)
	q, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL: `SELECT d.auth_method, x.state, x.token_version
			FROM auth_collection_connections c
			JOIN auth_collection_definitions d ON d.id=c.collection_id
			JOIN identity_users u ON u.subject=c.owner_subject
			LEFT JOIN saas_connection_credentials x
				ON x.connection_id=c.id AND x.owner_subject=c.owner_subject
				AND x.collection_id=c.collection_id AND x.generation=c.generation
			WHERE c.id=? AND c.owner_subject=? AND c.collection_id=?
				AND u.disabled=0 AND (u.user_expires_at_unix_ms IS NULL OR u.user_expires_at_unix_ms>?)
				AND (` + g + `)
			ORDER BY CASE WHEN x.state IN ('ready','refreshing') THEN 0 WHEN x.state='revoked' THEN 1 ELSE 2 END, COALESCE(x.token_version,0) DESC
			LIMIT 1`,
		Args:        args,
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return CredentialSummary{}, false, err
	}
	if len(q.Rows) != 1 || len(q.Rows[0]) != 3 {
		return CredentialSummary{}, false, nil
	}
	method, _ := q.Rows[0][0].(string)
	return summarizeCredentialRow(method, q.Rows[0][1], q.Rows[0][2]), true, nil
}

// CollectionCredentialSummaries returns secret-free credential summaries keyed
// by connection ID for all connections owned by owner in collectionID.
func (s *CredentialStore) CollectionCredentialSummaries(ctx context.Context, owner, collectionID string, authority func() (string, []any)) (map[string]CredentialSummary, error) {
	if ctx == nil || s == nil || s.db == nil || !validText(owner) || !validText(collectionID) {
		return nil, nil
	}
	g, ga, err := authorityGuard(authority)
	if err != nil {
		return nil, err
	}
	args := append([]any{owner, collectionID, s.now()}, ga...)
	q, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL: `SELECT c.id, d.auth_method, x.state, x.token_version
			FROM auth_collection_connections c
			JOIN auth_collection_definitions d ON d.id=c.collection_id
			JOIN identity_users u ON u.subject=c.owner_subject
			LEFT JOIN saas_connection_credentials x
				ON x.connection_id=c.id AND x.owner_subject=c.owner_subject
				AND x.collection_id=c.collection_id AND x.generation=c.generation
			WHERE c.owner_subject=? AND c.collection_id=?
				AND u.disabled=0 AND (u.user_expires_at_unix_ms IS NULL OR u.user_expires_at_unix_ms>?)
				AND (` + g + `)
			ORDER BY c.id, CASE WHEN x.state IN ('ready','refreshing') THEN 0 WHEN x.state='revoked' THEN 1 ELSE 2 END, COALESCE(x.token_version,0) DESC`,
		Args:        args,
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return nil, err
	}
	out := make(map[string]CredentialSummary, len(q.Rows))
	for _, row := range q.Rows {
		if len(row) != 4 {
			continue
		}
		id, _ := row[0].(string)
		if _, exists := out[id]; exists {
			continue
		}
		method, _ := row[1].(string)
		out[id] = summarizeCredentialRow(method, row[2], row[3])
	}
	return out, nil
}
