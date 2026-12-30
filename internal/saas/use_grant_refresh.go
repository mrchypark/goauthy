package saas

import (
	"context"

	"github.com/mrchypark/rhiza"
)

// RefreshOAuth2UseGrant permits one upstream refresh only under separately
// opted-in owner consent. It returns public status, never provider credentials.
// An expired upstream access token is eligible; an expired consumer token or
// consent is not. A failed/ambiguous exchange is never automatically retried.
func (s *CredentialStore) RefreshOAuth2UseGrant(ctx context.Context, providers *ProviderStore, owner, consumer, grantID, resource string, expectedVersion int64, authority func() (string, []any)) (OAuth2Status, error) {
	if expectedVersion < 1 || expectedVersion == 1<<63-1 {
		return OAuth2Status{}, ErrUseGrantInvalid
	}
	g, guard, err := s.authorizeUseRefresh(ctx, owner, consumer, grantID, resource, authority)
	if err != nil {
		return OAuth2Status{}, err
	}
	return s.RefreshOAuth2(ctx, providers, owner, g.CollectionID, g.ConnectionID, expectedVersion, guard)
}

func (s *CredentialStore) authorizeUseRefresh(ctx context.Context, owner, consumer, grantID, resource string, authority func() (string, []any)) (UseGrant, func() (string, []any), error) {
	g, auth, aa, err := s.loadUseGrant(ctx, owner, consumer, grantID, resource, "credential_delivery", authority)
	if err != nil {
		return UseGrant{}, nil, err
	}
	if !g.AllowRefresh || g.ConnectorDigest != "" || g.ProviderRevision < 1 {
		return UseGrant{}, nil, ErrUseGrantNotFound
	}
	policy := `EXISTS(SELECT 1` + usePolicyWithoutState + ` AND d.auth_method='oauth2' AND c.generation=? AND m.generation=? AND x.provider_id=? AND p.revision=? AND x.token_version>0)`
	pa := append(s.usePolicyArgs(g), g.Generation, g.ConsumerGeneration, g.ProviderID, g.ProviderRevision)
	q, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL: `SELECT x.state,x.refresh_claimed_at_unix_ms,CASE WHEN p.enabled=1 AND p.deleted=0 AND p.connector_json!='' AND json_valid(p.connector_json) AND json_extract(p.connector_json,'$.refresh.enabled')=1 AND json_extract(p.connector_json,'$.refresh.token_rotation')='reusable' THEN 1 ELSE 0 END FROM saas_connection_credentials x JOIN saas_providers p ON p.id=x.provider_id WHERE x.connection_id=? AND ` + policy + ` AND (` + auth + `)`,
		Args:        append(append([]any{g.ConnectionID}, pa...), aa...),
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return UseGrant{}, nil, err
	}
	if len(q.Rows) != 1 || len(q.Rows[0]) != 3 {
		return UseGrant{}, nil, ErrUseGrantNotFound
	}
	state, _ := q.Rows[0][0].(string)
	reusable, _ := q.Rows[0][2].(int64)
	if state == "refreshing" {
		claimedAt, hasClaimedAt := q.Rows[0][1].(int64)
		if reusable != 1 || (hasClaimedAt && claimedAt+refreshClaimLeaseMS > s.now()) {
			return UseGrant{}, nil, ErrUseGrantConflict
		}
	} else if state != "ready" {
		return UseGrant{}, nil, ErrUseGrantNotFound
	}
	guard := func() (string, []any) {
		auth, aa, err := authorityGuard(authority)
		if err != nil {
			return "0", nil
		}
		// The credential operations themselves fence version and refresh claim.
		// Pinning the ready-only use guard here would reject our own claim and
		// lose a successfully rotated upstream token at CompleteRefresh.
		policy, pa := s.useStatePolicy(g, 0, true)
		args := append([]any{g.ID, g.Revision, s.now()}, pa...)
		args = append(args, aa...)
		return `EXISTS(SELECT 1 FROM saas_use_grants WHERE id=? AND revision=? AND revoked=0 AND allow_refresh=1 AND expires_at_unix_ms>?) AND ` + policy + ` AND (` + auth + `)`, args
	}
	return g, guard, nil
}
