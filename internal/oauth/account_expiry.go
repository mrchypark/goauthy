package oauth

import (
	"context"
	"time"

	"github.com/mrchypark/goauthy/internal/clients"
	"github.com/mrchypark/rhiza"
	"github.com/ory/fosite"
)

type accountExpiryContextKey struct{}
type skipExchangeAncestryKey struct{}

type accountExpiry struct {
	subject            string
	deadline           *int64 // Only SQL NULL is unlimited.
	tableSID, clientID string
}

// Replaced with the submission clock before a replicated Execute. Never send
// a local clock expression to followers or freeze this cutoff at request start.
type accountExpiryCutoff struct{}

func (s *Store) issuanceAccounts(ctx context.Context, request fosite.AccessRequester) (context.Context, error) {
	subjects, err := tokenAccountSubjects(request)
	if err != nil {
		return ctx, fosite.ErrInvalidGrant
	}
	ctx, err = s.accountContext(ctx, subjects...)
	if err != nil {
		return ctx, err
	}
	if len(subjects) >= 1 && isUserTableSubject(subjects[0]) {
		session, ok := request.GetSession().(*fosite.DefaultSession)
		if !ok || request.GetClient() == nil {
			return ctx, fosite.ErrInvalidGrant
		}
		sid, _ := session.Extra[oidcSessionIDExtra].(string)
		ctx, err = s.bindUserTableIssuance(ctx, subjects[0], sid, request.GetClient().GetID())
		if err != nil {
			return ctx, err
		}
	}
	if err := capAccountSession(ctx, request.GetSession(), s.now().UTC()); err != nil {
		return ctx, err
	}
	return ctx, nil
}

// accountContext captures exact nullable deadlines for a subsequent guarded
// mutation. Identity reads do not replace the final replicated write guard.
func (s *Store) accountContext(ctx context.Context, subjects ...string) (context.Context, error) {
	accounts := make([]accountExpiry, 0, len(subjects))
	for _, subject := range subjects {
		if tableID, userID, ok := parseUserTableSubject(subject); ok {
			result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT 1 FROM login_collection_users u
				JOIN login_collection_definitions d ON d.id=u.collection_id
				WHERE u.collection_id=? AND u.id=? AND u.disabled=0 AND d.enabled=1`, Args: []any{tableID, userID}, Consistency: rhiza.ConsistencyLinearizable})
			if err != nil {
				return ctx, err
			}
			if len(result.Rows) != 1 {
				return ctx, fosite.ErrInvalidGrant
			}
			accounts = append(accounts, accountExpiry{subject: subject})
			continue
		}
		result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT user_expires_at_unix_ms FROM identity_users WHERE subject=? AND disabled=0`, Args: []any{subject}, Consistency: rhiza.ConsistencyLinearizable})
		if err != nil {
			return ctx, err
		}
		if len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
			return ctx, fosite.ErrInvalidGrant
		}
		account := accountExpiry{subject: subject}
		if value := result.Rows[0][0]; value != nil {
			deadline, ok := value.(int64)
			if !ok || deadline < 0 {
				return ctx, fosite.ErrInvalidGrant
			}
			account.deadline = &deadline
		}
		accounts = append(accounts, account)
	}
	return context.WithValue(ctx, accountExpiryContextKey{}, accounts), nil
}

// validateTokenAccounts belongs at consumption boundaries, not raw storage
// lookup: Fosite also uses raw lookups to discover tokens for explicit revocation
// and to detect refresh reuse. Hiding a row there can turn revocation into a no-op.
func (s *Store) validateTokenAccounts(ctx context.Context, request fosite.Requester) error {
	if request == nil || request.GetSession() == nil {
		return fosite.ErrInactiveToken
	}
	subjects, err := tokenAccountSubjects(request)
	if err != nil {
		return fosite.ErrInactiveToken
	}
	if len(subjects) == 0 {
		if err := s.validateExchangeAncestry(ctx, request); err != nil {
			return fosite.ErrInactiveToken
		}
		// machineTokenSubject accepted a durable machine representation.
		return nil
	}
	// Evaluate all accounts in one linearizable query, using the millisecond
	// policy boundary rather than JWT rounding or the eventual expiry worker.
	guard := ""
	args := []any{}
	now := s.now().UTC().UnixMilli()
	for index, subject := range subjects {
		if _, _, ok := parseUserTableSubject(subject); ok {
			if index > 0 {
				// Actor table sessions have their own persisted parent reference;
				// never apply the root SID to a different table account.
				guard += ` AND EXISTS (SELECT 1 FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id WHERE u.collection_id=? AND u.id=? AND u.disabled=0 AND d.enabled=1)`
				tableID, userID, _ := parseUserTableSubject(subject)
				args = append(args, tableID, userID)
				continue
			}
			session, ok := request.GetSession().(*fosite.DefaultSession)
			if !ok || session.Extra == nil {
				return fosite.ErrInactiveToken
			}
			sid, _ := session.Extra[oidcSessionIDExtra].(string)
			tableGuard, tableArgs := userTableSessionGuard(subject, sid, request.GetClient().GetID(), now)
			if tableGuard == " AND 0" {
				return fosite.ErrInactiveToken
			}
			guard += tableGuard
			args = append(args, tableArgs...)
			continue
		}
		guard += ` AND EXISTS (SELECT 1 FROM identity_users WHERE subject=? AND disabled=0
			AND (user_expires_at_unix_ms IS NULL OR user_expires_at_unix_ms>?))`
		args = append(args, subject, now)
	}
	if _, skip := ctx.Value(skipExchangeAncestryKey{}).(bool); !skip {
		if err := s.validateExchangeAncestry(ctx, request); err != nil {
			return fosite.ErrInactiveToken
		}
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT 1 WHERE 1=1` + guard, Args: args, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return err
	}
	if len(result.Rows) != 1 {
		return fosite.ErrInactiveToken
	}
	return nil
}

// validateExchangeAncestry follows private non-bearer signature references.
// The path check bounds recursive SQL and rejects cycles rather than accepting
// an ambiguous delegation graph.
func (s *Store) validateExchangeAncestry(ctx context.Context, request fosite.Requester) error {
	session, ok := request.GetSession().(*fosite.DefaultSession)
	if !ok || session.Extra == nil {
		return nil
	}
	source, sourceOK := session.Extra[exchangeParentSourceExtra].(string)
	actor, actorOK := session.Extra[exchangeParentActorExtra].(string)
	if _, present := session.Extra[exchangeParentSourceExtra]; present && (!sourceOK || source == "") {
		return fosite.ErrInactiveToken
	}
	if _, present := session.Extra[exchangeParentActorExtra]; present && (!actorOK || actor == "") {
		return fosite.ErrInactiveToken
	}
	if source == "" && actor == "" {
		return nil
	}
	if source == "" {
		return fosite.ErrInactiveToken
	}
	now := s.now().UTC().UnixMilli()
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `WITH RECURSIVE deps(signature,path,depth) AS (
		SELECT ?, ',' || ? || ',', 1
		UNION ALL SELECT ?, ',' || ? || ',', 1 WHERE ?<>''
		UNION ALL
		SELECT json_extract(r.request_json,'$.extra.goauthy_exchange_source_signature'), d.path || json_extract(r.request_json,'$.extra.goauthy_exchange_source_signature') || ',', d.depth+1
		FROM deps d JOIN oauth_token_requests r ON r.signature=d.signature
		WHERE d.depth<32 AND json_type(r.request_json,'$.extra.goauthy_exchange_source_signature')='text'
		AND instr(d.path, ',' || json_extract(r.request_json,'$.extra.goauthy_exchange_source_signature') || ',')=0
		UNION ALL
		SELECT json_extract(r.request_json,'$.extra.goauthy_exchange_actor_signature'), d.path || json_extract(r.request_json,'$.extra.goauthy_exchange_actor_signature') || ',', d.depth+1
		FROM deps d JOIN oauth_token_requests r ON r.signature=d.signature
		WHERE d.depth<32 AND json_type(r.request_json,'$.extra.goauthy_exchange_actor_signature')='text'
		AND instr(d.path, ',' || json_extract(r.request_json,'$.extra.goauthy_exchange_actor_signature') || ',')=0
	), invalid AS (
		SELECT 1 FROM deps d WHERE NOT EXISTS(SELECT 1 FROM oauth_access_tokens a WHERE a.signature=d.signature AND a.expires_at_unix_ms>?)
		UNION ALL SELECT 1 FROM deps WHERE depth>=32
		UNION ALL SELECT 1 FROM deps d JOIN oauth_token_requests r ON r.signature=d.signature WHERE
			(json_type(r.request_json,'$.extra.goauthy_exchange_source_signature') IS NOT NULL AND json_type(r.request_json,'$.extra.goauthy_exchange_source_signature')<>'text') OR
			(json_type(r.request_json,'$.extra.goauthy_exchange_actor_signature') IS NOT NULL AND json_type(r.request_json,'$.extra.goauthy_exchange_actor_signature')<>'text') OR
			(json_type(r.request_json,'$.extra.goauthy_exchange_source_signature')='text' AND instr(d.path, ',' || json_extract(r.request_json,'$.extra.goauthy_exchange_source_signature') || ',')>0) OR
			(json_type(r.request_json,'$.extra.goauthy_exchange_actor_signature')='text' AND instr(d.path, ',' || json_extract(r.request_json,'$.extra.goauthy_exchange_actor_signature') || ',')>0)
	) SELECT signature FROM deps WHERE NOT EXISTS(SELECT 1 FROM invalid)`, Args: []any{source, source, actor, actor, actor, now}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) == 0 {
		return fosite.ErrInactiveToken
	}
	for _, row := range result.Rows {
		if len(row) != 1 {
			return fosite.ErrInactiveToken
		}
		signature, ok := row[0].(string)
		if !ok || signature == "" {
			return fosite.ErrInactiveToken
		}
		parent, loadErr := s.GetAccessTokenSession(ctx, signature, &fosite.DefaultSession{})
		if loadErr != nil || s.validateAncestorClient(ctx, parent) != nil || s.validateTokenAccounts(context.WithValue(ctx, skipExchangeAncestryKey{}, true), parent) != nil {
			return fosite.ErrInactiveToken
		}
	}
	return nil
}

func (s *Store) validateAncestorClient(ctx context.Context, request fosite.Requester) error {
	managed, ok := request.GetClient().(*clients.Client)
	if !ok {
		return nil
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT 1 FROM managed_oauth_clients WHERE id=? AND generation=? AND revision=? AND enabled=1 AND deleted=0 AND COALESCE(json_extract(metadata_json,'$.user_table_id'),'_admin')=CASE WHEN ?='' THEN '_admin' ELSE ? END`, Args: []any{managed.ID, managed.Generation, managed.Revision, managed.UserTableID, managed.UserTableID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil || len(result.Rows) != 1 {
		return fosite.ErrInactiveToken
	}
	return nil
}

func capAuthorizeCodeSession(ctx context.Context, session fosite.Session, now time.Time) error {
	limit := accountDeadline(ctx)
	if limit.IsZero() {
		return nil
	}
	if !limit.After(now) {
		return fosite.ErrInvalidGrant
	}
	if expiry := session.GetExpiresAt(fosite.AuthorizeCode); expiry.IsZero() || expiry.After(limit) {
		session.SetExpiresAt(fosite.AuthorizeCode, limit)
	}
	return nil
}

func accountDeadline(ctx context.Context) time.Time {
	accounts, _ := ctx.Value(accountExpiryContextKey{}).([]accountExpiry)
	var limit time.Time
	for _, account := range accounts {
		if account.deadline != nil {
			// JWT NumericDate is in seconds. Round down, never extend an account
			// deadline to the next second, and use that same cap in persisted rows.
			deadline := time.UnixMilli(*account.deadline).UTC().Truncate(time.Second)
			if limit.IsZero() || deadline.Before(limit) {
				limit = deadline
			}
		}
	}
	return limit
}

func capAccountSession(ctx context.Context, session fosite.Session, now time.Time) error {
	limit := accountDeadline(ctx)
	if limit.IsZero() {
		return nil
	}
	if !limit.After(now) {
		return fosite.ErrInvalidGrant
	}
	for _, kind := range []fosite.TokenType{fosite.AccessToken, fosite.RefreshToken} {
		if expiry := session.GetExpiresAt(kind); expiry.IsZero() || expiry.After(limit) {
			session.SetExpiresAt(kind, limit)
		}
	}
	return nil
}

func (tx *transaction) accountExpiryGuard() (string, []any) {
	var guard string
	var args []any
	for _, account := range tx.accounts {
		if isUserTableSubject(account.subject) {
			if account.tableSID == "" || account.clientID == "" {
				tableID, userID, ok := parseUserTableSubject(account.subject)
				if !ok {
					return ` AND 0`, nil
				}
				guard += ` AND EXISTS (SELECT 1 FROM login_collection_users u JOIN login_collection_definitions d ON d.id=u.collection_id WHERE u.collection_id=? AND u.id=? AND u.disabled=0 AND d.enabled=1)`
				args = append(args, tableID, userID)
				continue
			}
			tableGuard, tableArgs := userTableSessionGuard(account.subject, account.tableSID, account.clientID, accountExpiryCutoff{})
			guard += tableGuard
			args = append(args, tableArgs...)
			continue
		}
		var deadline any
		if account.deadline != nil {
			deadline = *account.deadline
		}
		guard += ` AND EXISTS (SELECT 1 FROM identity_users WHERE subject=? AND disabled=0
			AND user_expires_at_unix_ms IS ? AND (user_expires_at_unix_ms IS NULL OR user_expires_at_unix_ms > ?))`
		args = append(args, account.subject, deadline, accountExpiryCutoff{})
	}
	return guard, args
}

// Recheck after signing/commit, before writing any successful response bytes.
// A subsequent network delay or offline RP verification cannot be made atomic
// with the database; tokens themselves retain the bounded signed expiry.
func (s *Store) validateIssuanceAccounts(ctx context.Context) error {
	accounts, _ := ctx.Value(accountExpiryContextKey{}).([]accountExpiry)
	if len(accounts) == 0 {
		return nil
	}
	guard, args := (&transaction{accounts: accounts}).accountExpiryGuard()
	for i, arg := range args {
		if _, ok := arg.(accountExpiryCutoff); ok {
			args[i] = s.now().UTC().UnixMilli()
		}
	}
	result, err := s.db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT 1 WHERE 1=1` + guard, Args: args, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return err
	}
	if len(result.Rows) != 1 || (!accountDeadline(ctx).IsZero() && !accountDeadline(ctx).After(s.now().UTC())) {
		return fosite.ErrInvalidGrant
	}
	return nil
}
