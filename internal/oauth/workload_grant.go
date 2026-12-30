package oauth

import (
	"context"
	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/rhiza"
)

// Only the selected grant supplies an owner. The guard travels with every
// credential read and refresh claim, including the post-exchange commit.
func (s *Server) workloadGrantAuthority(ctx context.Context, client *clients.Client, signature, id, audience string) (string, func() (string, []any), error) {
	if id == "" || client.Generation == "" || client.Revision < 1 {
		return "", nil, ErrResourceAuthorization
	}
	const from = ` FROM saas_use_grants wg JOIN managed_oauth_clients wc ON wc.id=wg.consumer_client_id AND wc.generation=wg.consumer_generation
 JOIN oauth_access_tokens wat ON wat.client_id=wc.id
 WHERE wg.id=? AND wg.resource=? AND wg.allow_workload=1 AND wg.revoked=0 AND wg.mode='credential_delivery' AND wg.connector_digest=''
 AND wg.expires_at_unix_ms>? AND wc.id=? AND wc.enabled=1 AND wc.deleted=0 AND wc.generation=? AND wc.revision=?
 AND json_extract(wc.metadata_json,'$.service_account')=1 AND json_extract(wc.metadata_json,'$.confidential')=1
 AND wat.signature=? AND wat.expires_at_unix_ms>? AND EXISTS(SELECT 1 FROM json_each(wat.granted_scopes) WHERE value='goauthy.connections.use')
 AND EXISTS(SELECT 1 FROM json_each(wat.granted_audience) WHERE value=?)`
	args := func() []any {
		now := s.store.now().UnixMilli()
		return []any{id, audience, now, client.ID, client.Generation, client.Revision, signature, now, audience}
	}
	q, err := s.store.db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT wg.owner_subject,wg.revision" + from, Args: args(), Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return "", nil, err
	}
	if len(q.Rows) != 1 || len(q.Rows[0]) != 2 {
		return "", nil, ErrResourceAuthorization
	}
	owner, _ := q.Rows[0][0].(string)
	revision, _ := q.Rows[0][1].(int64)
	if owner == "" || revision < 1 {
		return "", nil, ErrResourceAuthorization
	}
	return owner, func() (string, []any) {
		return "EXISTS(SELECT 1" + from + " AND wg.owner_subject=? AND wg.revision=?)", append(args(), owner, revision)
	}, nil
}
