package saas

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math/rand/v2"
	"time"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza"
)

const (
	defaultProactiveRefreshInterval = 30 * time.Second
	defaultProactiveRefreshBatch    = 16
	proactiveSkipBackoffMS          = int64(15 * time.Minute / time.Millisecond)
)

// ProactiveRefreshBatchResult summarizes one HA-safe background refresh pass.
type ProactiveRefreshBatchResult struct {
	Backfilled int
	Scanned    int
	Refreshed  int
	Failed     int
	Skipped    int
}

type proactiveProviderSpec struct {
	id          string
	callbackURI string
	windowMS    int64
	reusable    bool
}

type proactiveCandidate struct {
	connectionID string
	owner        string
	collectionID string
	providerID   string
	generation   string
	tokenVersion int64
	state        string
	tokenExpiry  int64
}

// RunProactiveRefreshBatch scans at most limit due proactive OAuth2 credentials
// and attempts one distributed CAS-claimed refresh per candidate. Multiple HA
// pods may run this concurrently; only the CAS claim winner contacts the
// upstream provider.
func (s *CredentialStore) RunProactiveRefreshBatch(ctx context.Context, providers *ProviderStore, limit int) (ProactiveRefreshBatchResult, error) {
	if ctx == nil || s == nil || s.db == nil || providers == nil {
		return ProactiveRefreshBatchResult{}, nil
	}
	if limit < 1 {
		limit = defaultProactiveRefreshBatch
	}
	specs, err := s.listProactiveProviders(ctx)
	if err != nil || len(specs) == 0 {
		return ProactiveRefreshBatchResult{}, err
	}
	var out ProactiveRefreshBatchResult
	backfilled, err := s.backfillProactiveExpiries(ctx, limit)
	if err != nil {
		return out, err
	}
	out.Backfilled = backfilled

	now := s.now()
	remaining := limit
	for _, spec := range specs {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if remaining <= 0 {
			break
		}
		cands, err := s.listDueProactiveCandidates(ctx, spec, now, remaining)
		if err != nil {
			return out, err
		}
		if len(cands) == 0 {
			continue
		}
		authority := proactiveSystemAuthority(spec.id)
		_, providerGuard, err := oauth2Provider(ctx, providers, spec.id, spec.callbackURI, authority)
		if err != nil {
			for _, cand := range cands {
				out.Scanned++
				out.Skipped++
				s.backoffProactiveCandidate(ctx, cand, now)
			}
			continue
		}
		oauthClient, err := providers.LoadOAuth2(ctx, spec.id, providerGuard)
		if err != nil {
			for _, cand := range cands {
				out.Scanned++
				out.Failed++
				s.backoffProactiveCandidate(ctx, cand, now)
			}
			continue
		}
		for _, cand := range cands {
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			out.Scanned++
			remaining--
			refreshed, skipped, err := s.refreshProactiveCandidate(ctx, oauthClient, providerGuard, spec.reusable, cand)
			if err != nil {
				out.Failed++
				slog.Warn("proactive SaaS OAuth2 refresh failed", "connection_id", cand.connectionID, "provider_id", cand.providerID, "error", err)
				continue
			}
			if skipped {
				out.Skipped++
				continue
			}
			if refreshed {
				out.Refreshed++
			}
		}
	}
	return out, nil
}

func (s *CredentialStore) listProactiveProviders(ctx context.Context) ([]proactiveProviderSpec, error) {
	q, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL: `SELECT id,connector_json,callback_uri
			FROM saas_providers
			WHERE enabled=1 AND deleted=0 AND kind='oauth2'
			  AND identity_endpoint!='' AND subject_field!=''
			  AND connector_json!='' AND json_valid(connector_json)
			  AND json_extract(connector_json,'$.refresh.enabled')=1
			  AND json_extract(connector_json,'$.refresh.strategy')='proactive'
			ORDER BY id`,
		Consistency: rhiza.ConsistencyLocal,
	})
	if err != nil {
		return nil, err
	}
	specs := make([]proactiveProviderSpec, 0, len(q.Rows))
	for _, row := range q.Rows {
		if len(row) != 3 {
			continue
		}
		id, ok0 := row[0].(string)
		raw, ok1 := row[1].(string)
		cb, ok2 := row[2].(string)
		if !ok0 || !ok1 || !ok2 {
			continue
		}
		var policy OAuth2Policy
		if json.Unmarshal([]byte(raw), &policy) != nil {
			continue
		}
		windowMS, ok := policy.proactive()
		if !ok {
			continue
		}
		specs = append(specs, proactiveProviderSpec{
			id:          id,
			callbackURI: cb,
			windowMS:    windowMS,
			reusable:    policy.reusableRefreshToken(),
		})
	}
	return specs, nil
}

// backfillProactiveExpiries populates token_expiry_unix_ms for pre-v140 rows
// (where the column is NULL) on proactive providers. Rows without a refresh
// token or expiry are persisted as 0 so they are never re-scanned.
func (s *CredentialStore) backfillProactiveExpiries(ctx context.Context, limit int) (int, error) {
	q, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL: `SELECT x.connection_id,x.owner_subject,x.collection_id,x.provider_id,x.generation,x.token_version,x.credential
			FROM saas_connection_credentials x
			JOIN saas_providers p ON p.id=x.provider_id
			JOIN auth_collection_connections c ON c.id=x.connection_id AND c.generation=x.generation
			JOIN auth_collection_definitions d ON d.id=x.collection_id
			WHERE x.state='ready' AND x.token_expiry_unix_ms IS NULL
			  AND p.enabled=1 AND p.deleted=0 AND p.kind='oauth2'
			  AND p.connector_json!='' AND json_valid(p.connector_json)
			  AND json_extract(p.connector_json,'$.refresh.enabled')=1
			  AND json_extract(p.connector_json,'$.refresh.strategy')='proactive'
			  AND d.enabled=1 AND d.deleted=0 AND d.auth_method='oauth2'
			ORDER BY x.connection_id
			LIMIT ?`,
		Args:        []any{int64(limit)},
		Consistency: rhiza.ConsistencyLocal,
	})
	if err != nil || len(q.Rows) == 0 {
		return 0, err
	}
	updated := 0
	for _, row := range q.Rows {
		if ctx.Err() != nil {
			return updated, ctx.Err()
		}
		if len(row) != 7 {
			continue
		}
		connID, ok0 := row[0].(string)
		owner, ok1 := row[1].(string)
		collID, ok2 := row[2].(string)
		provID, ok3 := row[3].(string)
		gen, ok4 := row[4].(string)
		ver, ok5 := row[5].(int64)
		env, ok6 := row[6].([]byte)
		if !ok0 || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
			continue
		}
		b := credentialBinding{
			Owner:        owner,
			CollectionID: collID,
			ConnectionID: connID,
			ProviderID:   provID,
			Generation:   gen,
			TokenVersion: ver,
		}
		val, err := openCredential(s.keys, b, env)
		expiry := int64(0)
		if err == nil {
			expiry = tokenExpiryUnixMS(val)
		}
		r, err := storage.Execute(storage.WithAsyncWrite(ctx), s.db, rhiza.ExecuteRequest{
			RequestID: "saas-proactive-backfill-" + randomCredentialClaim(),
			SQL:       `UPDATE saas_connection_credentials SET token_expiry_unix_ms=? WHERE connection_id=? AND token_version=? AND token_expiry_unix_ms IS NULL`,
			Args:      []any{expiry, connID, ver},
		})
		if err == nil && r.Status == "committed" && r.MutationReceipt.RowsAffected == 1 {
			updated++
		}
	}
	return updated, nil
}

func (s *CredentialStore) listDueProactiveCandidates(ctx context.Context, spec proactiveProviderSpec, now int64, limit int) ([]proactiveCandidate, error) {
	horizon := now + spec.windowMS
	var sql string
	var args []any
	if spec.reusable {
		sql = `SELECT x.connection_id,x.owner_subject,x.collection_id,x.provider_id,x.generation,x.token_version,x.state,COALESCE(x.token_expiry_unix_ms,0)
			FROM saas_connection_credentials x
			JOIN auth_collection_connections c ON c.id=x.connection_id AND c.generation=x.generation
			JOIN auth_collection_definitions d ON d.id=x.collection_id
			JOIN identity_users u ON u.subject=x.owner_subject
			WHERE x.provider_id=?
			  AND d.enabled=1 AND d.deleted=0 AND d.auth_method='oauth2'
			  AND EXISTS(SELECT 1 FROM json_each(d.providers_json) pp WHERE pp.type='text' AND pp.value=x.provider_id)
			  AND u.disabled=0 AND (u.user_expires_at_unix_ms IS NULL OR u.user_expires_at_unix_ms>?)
			  AND (x.refresh_retry_after_unix_ms IS NULL OR x.refresh_retry_after_unix_ms<=?)
			  AND (
			    (x.state='ready' AND x.token_expiry_unix_ms IS NOT NULL AND x.token_expiry_unix_ms>0 AND x.token_expiry_unix_ms<=?)
			    OR
			    (x.state='refreshing' AND (x.refresh_claimed_at_unix_ms IS NULL OR x.refresh_claimed_at_unix_ms + ? <= ?))
			  )
			ORDER BY COALESCE(x.token_expiry_unix_ms,0), x.connection_id
			LIMIT ?`
		args = []any{spec.id, now, now, horizon, refreshClaimLeaseMS, now, int64(limit)}
	} else {
		sql = `SELECT x.connection_id,x.owner_subject,x.collection_id,x.provider_id,x.generation,x.token_version,x.state,COALESCE(x.token_expiry_unix_ms,0)
			FROM saas_connection_credentials x
			JOIN auth_collection_connections c ON c.id=x.connection_id AND c.generation=x.generation
			JOIN auth_collection_definitions d ON d.id=x.collection_id
			JOIN identity_users u ON u.subject=x.owner_subject
			WHERE x.provider_id=?
			  AND d.enabled=1 AND d.deleted=0 AND d.auth_method='oauth2'
			  AND EXISTS(SELECT 1 FROM json_each(d.providers_json) pp WHERE pp.type='text' AND pp.value=x.provider_id)
			  AND u.disabled=0 AND (u.user_expires_at_unix_ms IS NULL OR u.user_expires_at_unix_ms>?)
			  AND (x.refresh_retry_after_unix_ms IS NULL OR x.refresh_retry_after_unix_ms<=?)
			  AND x.state='ready' AND x.token_expiry_unix_ms IS NOT NULL AND x.token_expiry_unix_ms>0 AND x.token_expiry_unix_ms<=?
			ORDER BY x.token_expiry_unix_ms, x.connection_id
			LIMIT ?`
		args = []any{spec.id, now, now, horizon, int64(limit)}
	}
	q, err := s.db.Query(ctx, rhiza.QueryRequest{
		SQL:         sql,
		Args:        args,
		Consistency: rhiza.ConsistencyLocal,
	})
	if err != nil {
		return nil, err
	}
	out := make([]proactiveCandidate, 0, len(q.Rows))
	for _, row := range q.Rows {
		if len(row) != 8 {
			continue
		}
		cand := proactiveCandidate{}
		var ok0, ok1, ok2, ok3, ok4, ok5, ok6, ok7 bool
		cand.connectionID, ok0 = row[0].(string)
		cand.owner, ok1 = row[1].(string)
		cand.collectionID, ok2 = row[2].(string)
		cand.providerID, ok3 = row[3].(string)
		cand.generation, ok4 = row[4].(string)
		cand.tokenVersion, ok5 = row[5].(int64)
		cand.state, ok6 = row[6].(string)
		cand.tokenExpiry, ok7 = row[7].(int64)
		if !ok0 || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 {
			continue
		}
		out = append(out, cand)
	}
	return out, nil
}

func (s *CredentialStore) backoffProactiveCandidate(ctx context.Context, cand proactiveCandidate, now int64) {
	_, _ = storage.Execute(storage.WithAsyncWrite(ctx), s.db, rhiza.ExecuteRequest{
		RequestID: "saas-proactive-backoff-" + randomCredentialClaim(),
		SQL:       `UPDATE saas_connection_credentials SET refresh_retry_after_unix_ms=? WHERE connection_id=? AND token_version=? AND (state='ready' OR (state='refreshing' AND (refresh_claimed_at_unix_ms IS NULL OR refresh_claimed_at_unix_ms + ? <= ?)))`,
		Args:      []any{now + proactiveSkipBackoffMS, cand.connectionID, cand.tokenVersion, refreshClaimLeaseMS, now},
	})
}

func proactiveSystemAuthority(providerID string) func() (string, []any) {
	return func() (string, []any) {
		return `EXISTS(SELECT 1 FROM saas_providers sp WHERE sp.id=? AND sp.enabled=1 AND sp.deleted=0 AND sp.kind='oauth2' AND sp.connector_json!='' AND json_valid(sp.connector_json) AND json_extract(sp.connector_json,'$.refresh.enabled')=1 AND json_extract(sp.connector_json,'$.refresh.strategy')='proactive')`, []any{providerID}
	}
}

func (s *CredentialStore) refreshProactiveCandidate(ctx context.Context, oauthClient *OAuth2, providerGuard func() (string, []any), reusable bool, cand proactiveCandidate) (bool, bool, error) {
	binding := credentialBinding{
		Owner:        cand.owner,
		CollectionID: cand.collectionID,
		ConnectionID: cand.connectionID,
		ProviderID:   cand.providerID,
		Generation:   cand.generation,
		TokenVersion: cand.tokenVersion,
	}
	_, err := s.refreshOAuth2WithOptions(ctx, oauthClient, binding, providerGuard, reusable)
	if err != nil {
		if errors.Is(err, ErrCredentialConflict) {
			// Another HA pod already claimed or refreshed this credential.
			return false, true, nil
		}
		if errors.Is(err, ErrCredentialNotFound) {
			// Unrefreshable (e.g., expired refresh token or missing refresh token);
			// apply backoff so it cannot starve healthy rows in LIMIT batches.
			s.backoffProactiveCandidate(ctx, cand, s.now())
			return false, true, nil
		}
		return false, false, err
	}
	return true, false, nil
}

// RunProactiveRefreshWorker runs periodic HA-safe proactive OAuth2 refreshes
// with startup and per-tick jitter until ctx is canceled.
func RunProactiveRefreshWorker(ctx context.Context, creds *CredentialStore, providers *ProviderStore, interval time.Duration) {
	if ctx == nil || creds == nil || providers == nil {
		return
	}
	if interval <= 0 {
		interval = defaultProactiveRefreshInterval
	}
	jitter := func(base time.Duration) time.Duration {
		spread := base / 5
		if spread <= 0 {
			return base
		}
		return base - spread + time.Duration(rand.Int64N(int64(2*spread)+1))
	}
	// Stagger initial tick across HA pods (0..interval/2).
	initial := interval / 2
	if initial > 0 {
		timer := time.NewTimer(time.Duration(rand.Int64N(int64(initial) + 1)))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
	for {
		passCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		_, err := creds.RunProactiveRefreshBatch(passCtx, providers, defaultProactiveRefreshBatch)
		cancel()
		if err != nil && ctx.Err() == nil {
			slog.Warn("proactive SaaS OAuth2 refresh batch error", "error", err)
		}
		timer := time.NewTimer(jitter(interval))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
