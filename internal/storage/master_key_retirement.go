package storage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mrchypark/goauthy/internal/audit"
	"github.com/mrchypark/rhiza"
)

const masterKeyRetirementHAMemberCount = 3

const (
	MasterKeyRetirementPrepared = "prepared"
	MasterKeyRetirementFenced   = "fenced"
	MasterKeyRetirementReady    = "ready"
	MasterKeyRetirementAborted  = "aborted"
)

var (
	ErrMasterKeyRetirementNotPrepared      = errors.New("master-key retirement is not prepared")
	ErrMasterKeyRetirementConflict         = errors.New("master-key retirement state conflict")
	ErrMasterKeyRetirementTransitionActive = errors.New("master-key retirement blocked during membership transition")
)

// noActiveMasterKeyRetirementSQLPredicate atomically rejects DCR topology
// mutations while a retirement epoch is active in prepared or fenced state.
const noActiveMasterKeyRetirementSQLPredicate = `NOT EXISTS (SELECT 1 FROM master_key_retirement_barrier WHERE barrier_id=1 AND state IN ('prepared','fenced'))`

// MasterKeyRetirementBarrierStatus summarizes the singleton retirement barrier
// row for transition gating without loading member or attestation rows.
type MasterKeyRetirementBarrierStatus struct {
	Present          bool
	Epoch            int64
	State            string
	OldKeyID         string
	ReplacementKeyID string
	MembershipDigest string
}

// Active reports whether an epoch currently holds an active retirement barrier
// (`prepared` or `fenced`) pinning cluster membership.
func (s MasterKeyRetirementBarrierStatus) Active() bool {
	return s.Present && (s.State == MasterKeyRetirementPrepared || s.State == MasterKeyRetirementFenced)
}

// LoadMasterKeyRetirementBarrierStatus reads the singleton retirement barrier
// row using linearizable consistency without requiring member rows.
func LoadMasterKeyRetirementBarrierStatus(ctx context.Context, db Database) (MasterKeyRetirementBarrierStatus, error) {
	if IsNilDatabase(db) {
		return MasterKeyRetirementBarrierStatus{}, errors.New("master-key retirement database is required")
	}
	result, err := db.Query(ctx, rhiza.QueryRequest{
		SQL:         `SELECT epoch, old_key_id, replacement_key_id, membership_digest, state, prepared_at_unix_ms, fenced_at_unix_ms, ready_at_unix_ms, aborted_at_unix_ms FROM master_key_retirement_barrier WHERE barrier_id=1`,
		Consistency: rhiza.ConsistencyLinearizable,
	})
	if err != nil {
		return MasterKeyRetirementBarrierStatus{}, err
	}
	if len(result.Rows) == 0 {
		return MasterKeyRetirementBarrierStatus{}, nil
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 9 {
		return MasterKeyRetirementBarrierStatus{}, errors.New("invalid master-key retirement barrier row")
	}
	barrier, err := decodeRetirementBarrier(result.Rows[0])
	if err != nil {
		return MasterKeyRetirementBarrierStatus{}, err
	}
	if barrier.Epoch <= 0 {
		return MasterKeyRetirementBarrierStatus{}, errors.New("invalid master-key retirement epoch")
	}
	return MasterKeyRetirementBarrierStatus{
		Present:          true,
		Epoch:            barrier.Epoch,
		State:            barrier.State,
		OldKeyID:         barrier.OldKeyID,
		ReplacementKeyID: barrier.ReplacementKeyID,
		MembershipDigest: barrier.MembershipDigest,
	}, nil
}

// retirementPrepareConflictClause binds a preparation to the exact prior
// generation: a chained epoch must retire the key the completed epoch
// installed, and a retried epoch must retire the same key as the attempt it
// replaces. Without the binding the mutation would accept any increasing epoch
// and rewrite the barrier from a state the caller never observed.
const retirementPrepareConflictClause = ` ON CONFLICT(barrier_id) DO UPDATE SET epoch=excluded.epoch, old_key_id=excluded.old_key_id, replacement_key_id=excluded.replacement_key_id, membership_digest=excluded.membership_digest, state='prepared', prepared_at_unix_ms=excluded.prepared_at_unix_ms, fenced_at_unix_ms=NULL, ready_at_unix_ms=NULL, aborted_at_unix_ms=NULL
			WHERE master_key_retirement_barrier.state IN ('aborted','ready') AND excluded.epoch > master_key_retirement_barrier.epoch
			  AND NOT EXISTS (SELECT 1 FROM master_key_retirement_generations WHERE old_key_id=excluded.replacement_key_id)
			  AND (master_key_retirement_barrier.state='aborted' AND master_key_retirement_barrier.old_key_id=excluded.old_key_id
			       OR master_key_retirement_barrier.state='ready' AND master_key_retirement_barrier.replacement_key_id=excluded.old_key_id)`

// retirementPreparedBarrierGuard keeps a member row in the same transaction as
// the barrier transition that authorizes it, so a preparation that lost a race
// leaves no orphaned membership behind.
const retirementPreparedBarrierGuard = `EXISTS (SELECT 1 FROM master_key_retirement_barrier WHERE barrier_id=1 AND epoch=? AND old_key_id=? AND replacement_key_id=? AND membership_digest=? AND state='prepared')`

// retirementFencedGenerationSQL captures the generation the barrier just
// fenced. The retired key stays named for good, so admission can reject it
// after a later epoch replaces the singleton barrier row (GA66-RETIRE-001).
const retirementFencedGenerationSQL = `INSERT INTO master_key_retirement_generations (epoch, old_key_id, replacement_key_id)
			SELECT epoch, old_key_id, replacement_key_id FROM master_key_retirement_barrier WHERE barrier_id=1 AND epoch=? AND state='fenced'
			ON CONFLICT DO NOTHING`

// retirementReadyGenerationSQL records completion, which is what the retired
// generation's own deletion overlap and acknowledgment count from
// (GA66-RETIRE-002).
const retirementReadyGenerationSQL = `INSERT INTO master_key_retirement_generations (epoch, old_key_id, replacement_key_id, ready_at_unix_ms)
			SELECT epoch, old_key_id, replacement_key_id, ready_at_unix_ms FROM master_key_retirement_barrier WHERE barrier_id=1 AND epoch=? AND state='ready'
			ON CONFLICT (epoch) DO UPDATE SET ready_at_unix_ms=excluded.ready_at_unix_ms WHERE master_key_retirement_generations.ready_at_unix_ms IS NULL`

// MasterKeyRetirementAuthorization is an immutable API-key authority snapshot
// for a guarded retirement mutation. The predicate is fixed to api_keys and
// api_key_access; callers cannot provide SQL.
type MasterKeyRetirementAuthorization struct {
	KeyName      string
	KeyDigest    string
	Group        string
	Right        string
	AuthorizedAt time.Time
}

// MasterKeyRetirementPrepareRequest is the operator-supplied Stage A input.
// It is deliberately inert: preparing a row does not inspect or delete keys.
type MasterKeyRetirementPrepareRequest struct {
	Epoch            int64
	OldKeyID         string
	ReplacementKeyID string
	MemberIDs        []string
	ExpectedNodeIDs  []string // compatibility alias for MemberIDs
	PreparedAt       time.Time
}

// MasterKeyRetirementStatus is the sanitized all-family evidence recorded by
// one member. Counts are references, never envelope or ciphertext material.
type MasterKeyRetirementStatus struct {
	OldReferences       int64
	NonActiveReferences int64
	LegacyReferences    int64
	TamperReferences    int64
	OIDCReferences      int64
	DCRReferences       int64
	UpstreamReferences  int64
	PasskeyEnabled      bool
	PasskeyReferences   int64
}

type MasterKeyRetirementAttestationRequest struct {
	Epoch               int64
	NodeID              string
	BootID              string
	ActiveKeyID         string
	AttestationSequence int64
	AttestedAt          time.Time
	Status              MasterKeyRetirementStatus
}

type MasterKeyRetirementAttestation struct {
	NodeID              string
	BootID              string
	ActiveKeyID         string
	AttestationSequence int64
	AttestedAt          time.Time
	Status              MasterKeyRetirementStatus
}

type MasterKeyRetirement struct {
	Epoch            int64
	OldKeyID         string
	ReplacementKeyID string
	Membership       []string
	MembershipDigest string
	State            string
	PreparedAt       time.Time
	FencedAt         time.Time
	ReadyAt          time.Time
	AbortedAt        time.Time
	Attestations     []MasterKeyRetirementAttestation
}

// PrepareMasterKeyRetirement creates or replays one exact-one or exact-three
// membership set. A new epoch is permitted after an earlier attempt was
// aborted, or after a completed epoch whose replacement key becomes the new
// old key, so rotations chain as A->B->C without state surgery.
func PrepareMasterKeyRetirement(ctx context.Context, db Database, req MasterKeyRetirementPrepareRequest) (MasterKeyRetirement, error) {
	return prepareMasterKeyRetirement(ctx, db, req, nil)
}

// PrepareMasterKeyRetirementGuarded revalidates API-key authority inside the
// same Rhiza mutation as the preparation writes.
func PrepareMasterKeyRetirementGuarded(ctx context.Context, db Database, req MasterKeyRetirementPrepareRequest, authorization MasterKeyRetirementAuthorization) (MasterKeyRetirement, error) {
	return prepareMasterKeyRetirement(ctx, db, req, &authorization)
}

// PrepareMasterKeyRetirementWithMembership prepares a retirement epoch against
// the verified MembershipSnapshot (supporting 3..64 managed voters).
func PrepareMasterKeyRetirementWithMembership(ctx context.Context, db Database, req MasterKeyRetirementPrepareRequest, membership MembershipSnapshot) (MasterKeyRetirement, error) {
	return prepareMasterKeyRetirementWithMembership(ctx, db, req, membership, nil)
}

// PrepareMasterKeyRetirementGuardedWithMembership prepares a retirement epoch
// against the verified MembershipSnapshot and API-key authority predicate.
func PrepareMasterKeyRetirementGuardedWithMembership(ctx context.Context, db Database, req MasterKeyRetirementPrepareRequest, membership MembershipSnapshot, authorization MasterKeyRetirementAuthorization) (MasterKeyRetirement, error) {
	return prepareMasterKeyRetirementWithMembership(ctx, db, req, membership, &authorization)
}

func prepareMasterKeyRetirement(ctx context.Context, db Database, req MasterKeyRetirementPrepareRequest, authorization *MasterKeyRetirementAuthorization) (MasterKeyRetirement, error) {
	if IsNilDatabase(db) {
		return MasterKeyRetirement{}, errors.New("master-key retirement database is required")
	}
	if err := validateRetirementAuthorization(authorization, "create"); err != nil {
		return MasterKeyRetirement{}, err
	}
	members, err := normalizeMemberIDs(req.MemberIDs, req.ExpectedNodeIDs)
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	return prepareMasterKeyRetirementWithMembers(ctx, db, req, members, retirementMembershipDigest(members), authorization)
}

func prepareMasterKeyRetirementWithMembership(ctx context.Context, db Database, req MasterKeyRetirementPrepareRequest, membership MembershipSnapshot, authorization *MasterKeyRetirementAuthorization) (MasterKeyRetirement, error) {
	if IsNilDatabase(db) {
		return MasterKeyRetirement{}, errors.New("master-key retirement database is required")
	}
	if err := validateRetirementAuthorization(authorization, "create"); err != nil {
		return MasterKeyRetirement{}, err
	}
	normalized, digest, err := normalizeRetirementMembership(membership)
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	if len(req.MemberIDs) > 0 {
		reqMembers, err := normalizeDistinctMemberIDs(req.MemberIDs)
		if err != nil {
			return MasterKeyRetirement{}, fmt.Errorf("invalid master-key retirement membership: %w", err)
		}
		if !sameStrings(reqMembers, normalized.MemberIDs) {
			return MasterKeyRetirement{}, fmt.Errorf("%w: request membership does not match authoritative membership", ErrMasterKeyRetirementConflict)
		}
	}
	if len(req.ExpectedNodeIDs) > 0 {
		expectedMembers, err := normalizeDistinctMemberIDs(req.ExpectedNodeIDs)
		if err != nil {
			return MasterKeyRetirement{}, fmt.Errorf("invalid master-key retirement membership: %w", err)
		}
		if !sameStrings(expectedMembers, normalized.MemberIDs) {
			return MasterKeyRetirement{}, fmt.Errorf("%w: expected node IDs do not match authoritative membership", ErrMasterKeyRetirementConflict)
		}
	}
	return prepareMasterKeyRetirementWithMembers(ctx, db, req, normalized.MemberIDs, digest, authorization)
}

func prepareMasterKeyRetirementWithMembers(ctx context.Context, db Database, req MasterKeyRetirementPrepareRequest, members []string, digest string, authorization *MasterKeyRetirementAuthorization) (MasterKeyRetirement, error) {
	if req.Epoch <= 0 || !validRetirementKeyID(req.OldKeyID) || !validRetirementKeyID(req.ReplacementKeyID) || req.OldKeyID == req.ReplacementKeyID {
		return MasterKeyRetirement{}, errors.New("invalid master-key retirement keys or epoch")
	}
	if err := validRetirementTime(req.PreparedAt); err != nil {
		return MasterKeyRetirement{}, fmt.Errorf("prepared time: %w", err)
	}
	if err := retirementReplayAuthorization(ctx, db, authorization, "create", req.PreparedAt); err != nil {
		return MasterKeyRetirement{}, err
	}
	current, err := LoadMasterKeyRetirement(ctx, db)
	if err != nil && !errors.Is(err, ErrMasterKeyRetirementNotPrepared) {
		return MasterKeyRetirement{}, err
	}
	if err == nil {
		if current.State == MasterKeyRetirementPrepared && samePreparation(current, req, members, digest) {
			return current, nil
		}
		// GA-STOR-005: allow a new epoch from ready state when the prior
		// replacement becomes the new old key (A→B→C rotation).
		switch current.State {
		case MasterKeyRetirementAborted:
			// The retried epoch must still retire the key the aborted attempt was
			// retiring; the mutation enforces the same relationship in SQL.
			if req.Epoch <= current.Epoch || req.OldKeyID != current.OldKeyID {
				return MasterKeyRetirement{}, fmt.Errorf("%w: cannot prepare epoch %d while epoch %d is %s", ErrMasterKeyRetirementConflict, req.Epoch, current.Epoch, current.State)
			}
		case MasterKeyRetirementReady:
			if req.OldKeyID != current.ReplacementKeyID || req.Epoch <= current.Epoch {
				return MasterKeyRetirement{}, fmt.Errorf("%w: cannot prepare epoch %d while epoch %d is %s", ErrMasterKeyRetirementConflict, req.Epoch, current.Epoch, current.State)
			}
		default:
			return MasterKeyRetirement{}, fmt.Errorf("%w: cannot prepare epoch %d while epoch %d is %s", ErrMasterKeyRetirementConflict, req.Epoch, current.Epoch, current.State)
		}
	}

	requestID := retirementRequestID("prepare", req.Epoch, req.OldKeyID, req.ReplacementKeyID, digest, req.PreparedAt.UnixMilli())
	statements := []rhiza.SQLStatement{}
	if authorization != nil {
		condition := `NOT EXISTS (SELECT 1 FROM master_key_retirement_barrier WHERE barrier_id=1)`
		conditionArgs := []any(nil)
		if err == nil {
			condition = `EXISTS (SELECT 1 FROM master_key_retirement_barrier WHERE barrier_id=1 AND state IN ('aborted','ready') AND epoch<? AND (state='aborted' AND old_key_id=? OR state='ready' AND replacement_key_id=?))`
			conditionArgs = []any{req.Epoch, req.OldKeyID, req.OldKeyID}
		}
		// A replacement key that a completed generation already retired can never
		// be admitted again, so a fence naming it would reject every writer. Keep
		// the audit stream clean by applying the same prohibition to the event.
		condition += ` AND NOT EXISTS (SELECT 1 FROM master_key_retirement_generations WHERE old_key_id=?)`
		conditionArgs = append(conditionArgs, req.ReplacementKeyID)
		event, eventErr := retirementAuditStatement(*authorization, requestID, "master_key_retirement.prepared", "prepare", req.Epoch, req.PreparedAt, condition, conditionArgs...)
		if eventErr != nil {
			return MasterKeyRetirement{}, eventErr
		}
		statements = append(statements, event)
	}
	barrierSQL := `INSERT INTO master_key_retirement_barrier (barrier_id, epoch, old_key_id, replacement_key_id, membership_digest, state, prepared_at_unix_ms) VALUES (1, ?, ?, ?, ?, 'prepared', ?)
		` + retirementPrepareConflictClause
	barrierArgs := []any{req.Epoch, req.OldKeyID, req.ReplacementKeyID, digest, req.PreparedAt.UnixMilli()}
	if authorization != nil {
		barrierSQL = `INSERT INTO master_key_retirement_barrier (barrier_id, epoch, old_key_id, replacement_key_id, membership_digest, state, prepared_at_unix_ms) SELECT 1, ?, ?, ?, ?, 'prepared', ? WHERE ` + retirementAuthorizationPredicate()
		barrierSQL += retirementPrepareConflictClause
		barrierArgs = append(barrierArgs, retirementAuthorizationArgs(*authorization, req.PreparedAt)...)
	}
	statements = append(statements, rhiza.SQLStatement{SQL: barrierSQL, Args: barrierArgs})
	if len(members) == 0 {
		return MasterKeyRetirement{}, errors.New("master-key retirement requires at least one member")
	}
	placeholders := make([]string, len(members))
	memberArgs := make([]any, 0, 1+len(members)+4+5)
	memberArgs = append(memberArgs, req.Epoch)
	for i, member := range members {
		placeholders[i] = "(?)"
		memberArgs = append(memberArgs, member)
	}
	memberSQL := `INSERT INTO master_key_retirement_members (epoch, node_id) SELECT ?, v.column1 FROM (VALUES ` + strings.Join(placeholders, ",") + `) AS v WHERE ` + retirementPreparedBarrierGuard
	memberArgs = append(memberArgs, req.Epoch, req.OldKeyID, req.ReplacementKeyID, digest)
	if authorization != nil {
		memberSQL += ` AND ` + retirementAuthorizationPredicate()
		memberArgs = append(memberArgs, retirementAuthorizationArgs(*authorization, req.PreparedAt)...)
	}
	statements = append(statements, rhiza.SQLStatement{SQL: memberSQL, Args: memberArgs})
	response, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: requestID, Statements: statements})
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	if authorization != nil && !retirementMutationApplied(response, int64(len(members)+2)) {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementConflict
	}
	result, err := LoadMasterKeyRetirement(ctx, db)
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	if !samePreparation(result, req, members, digest) || result.State != MasterKeyRetirementPrepared {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementConflict
	}
	return result, nil
}

func FenceMasterKeyRetirement(ctx context.Context, db Database, epoch int64, now time.Time) (MasterKeyRetirement, error) {
	return fenceMasterKeyRetirement(ctx, db, epoch, now, nil, nil)
}

// FenceMasterKeyRetirementGuarded revalidates API-key authority inside the
// same Rhiza mutation as the fence transition.
func FenceMasterKeyRetirementGuarded(ctx context.Context, db Database, epoch int64, now time.Time, authorization MasterKeyRetirementAuthorization) (MasterKeyRetirement, error) {
	return fenceMasterKeyRetirement(ctx, db, epoch, now, nil, &authorization)
}

// FenceMasterKeyRetirementWithMembership verifies live steady-state membership
// matches the prepared barrier before fencing.
func FenceMasterKeyRetirementWithMembership(ctx context.Context, db Database, epoch int64, now time.Time, membership MembershipSnapshot) (MasterKeyRetirement, error) {
	return fenceMasterKeyRetirement(ctx, db, epoch, now, &membership, nil)
}

// FenceMasterKeyRetirementGuardedWithMembership verifies live steady-state
// membership and API-key authority before fencing.
func FenceMasterKeyRetirementGuardedWithMembership(ctx context.Context, db Database, epoch int64, now time.Time, membership MembershipSnapshot, authorization MasterKeyRetirementAuthorization) (MasterKeyRetirement, error) {
	return fenceMasterKeyRetirement(ctx, db, epoch, now, &membership, &authorization)
}

func fenceMasterKeyRetirement(ctx context.Context, db Database, epoch int64, now time.Time, membership *MembershipSnapshot, authorization *MasterKeyRetirementAuthorization) (MasterKeyRetirement, error) {
	var (
		normalized MembershipSnapshot
		liveDigest string
	)
	if membership != nil {
		var err error
		normalized, liveDigest, err = normalizeRetirementMembership(*membership)
		if err != nil {
			return MasterKeyRetirement{}, err
		}
	}
	if epoch <= 0 {
		return MasterKeyRetirement{}, errors.New("invalid master-key retirement epoch")
	}
	if err := validRetirementTime(now); err != nil {
		return MasterKeyRetirement{}, fmt.Errorf("fence time: %w", err)
	}
	if err := retirementReplayAuthorization(ctx, db, authorization, "update", now); err != nil {
		return MasterKeyRetirement{}, err
	}
	if err := validateRetirementAuthorization(authorization, "update"); err != nil {
		return MasterKeyRetirement{}, err
	}
	current, err := LoadMasterKeyRetirement(ctx, db)
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	if current.Epoch != epoch {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementConflict
	}
	if membership != nil && (current.State == MasterKeyRetirementPrepared || current.State == MasterKeyRetirementFenced) {
		if current.MembershipDigest != liveDigest || !sameStrings(current.Membership, normalized.MemberIDs) {
			return MasterKeyRetirement{}, fmt.Errorf("%w: barrier membership %s does not match authoritative membership", ErrMasterKeyRetirementConflict, current.MembershipDigest)
		}
	}
	if current.State == MasterKeyRetirementFenced || current.State == MasterKeyRetirementReady {
		if err := retirementReplayAuthorization(ctx, db, authorization, "update", now); err != nil {
			return MasterKeyRetirement{}, err
		}
		return current, nil
	}
	if current.State != MasterKeyRetirementPrepared || now.Before(current.PreparedAt) {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementConflict
	}
	requestID := retirementRequestID("fence", epoch, current.OldKeyID, current.ReplacementKeyID, current.MembershipDigest, now.UnixMilli())
	sql := `UPDATE master_key_retirement_barrier SET state='fenced', fenced_at_unix_ms=? WHERE barrier_id=1 AND epoch=? AND state='prepared'`
	args := []any{now.UnixMilli(), epoch}
	auditCondition := `EXISTS (SELECT 1 FROM master_key_retirement_barrier WHERE barrier_id=1 AND epoch=? AND state='prepared')`
	auditArgs := []any{epoch}
	if membership != nil {
		sql += ` AND membership_digest=?`
		args = append(args, liveDigest)
		auditCondition = `EXISTS (SELECT 1 FROM master_key_retirement_barrier WHERE barrier_id=1 AND epoch=? AND state='prepared' AND membership_digest=?)`
		auditArgs = append(auditArgs, liveDigest)
	}
	statements := make([]rhiza.SQLStatement, 0, 2)
	if authorization != nil {
		event, eventErr := retirementAuditStatement(*authorization, requestID, "master_key_retirement.fenced", "fence", epoch, now, auditCondition, auditArgs...)
		if eventErr != nil {
			return MasterKeyRetirement{}, eventErr
		}
		statements = append(statements, event)
	}
	sql, args = retirementGuardedSQLAt(sql, args, authorization, now)
	statements = append(statements, rhiza.SQLStatement{SQL: sql, Args: args})
	statements = append(statements, rhiza.SQLStatement{SQL: retirementFencedGenerationSQL, Args: []any{epoch}})
	response, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: requestID, Statements: statements})
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	if authorization != nil && !retirementMutationApplied(response, 2) {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementConflict
	}
	result, err := LoadMasterKeyRetirement(ctx, db)
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	if result.Epoch != epoch || (result.State != MasterKeyRetirementFenced && result.State != MasterKeyRetirementReady) {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementConflict
	}
	return result, nil
}

// AttestMasterKeyRetirement stores one member's fresh, sanitized evidence.
// It is allowed only after the replicated fence and never transitions state.
func AttestMasterKeyRetirement(ctx context.Context, db Database, req MasterKeyRetirementAttestationRequest) (MasterKeyRetirement, error) {
	return attestMasterKeyRetirement(ctx, db, req, nil, nil)
}

// AttestMasterKeyRetirementGuarded revalidates API-key authority inside the
// same Rhiza mutation as the attestation write. Runtime workers should use
// AttestMasterKeyRetirement directly.
func AttestMasterKeyRetirementGuarded(ctx context.Context, db Database, req MasterKeyRetirementAttestationRequest, authorization MasterKeyRetirementAuthorization) (MasterKeyRetirement, error) {
	return attestMasterKeyRetirement(ctx, db, req, nil, &authorization)
}

// AttestMasterKeyRetirementWithMembership verifies live steady-state
// membership matches the fenced barrier and local node identity before
// recording the attestation.
func AttestMasterKeyRetirementWithMembership(ctx context.Context, db Database, req MasterKeyRetirementAttestationRequest, membership MembershipSnapshot) (MasterKeyRetirement, error) {
	return attestMasterKeyRetirement(ctx, db, req, &membership, nil)
}

// AttestMasterKeyRetirementGuardedWithMembership verifies live steady-state
// membership, local node identity, and API-key authority before recording the
// attestation.
func AttestMasterKeyRetirementGuardedWithMembership(ctx context.Context, db Database, req MasterKeyRetirementAttestationRequest, membership MembershipSnapshot, authorization MasterKeyRetirementAuthorization) (MasterKeyRetirement, error) {
	return attestMasterKeyRetirement(ctx, db, req, &membership, &authorization)
}

func attestMasterKeyRetirement(ctx context.Context, db Database, req MasterKeyRetirementAttestationRequest, membership *MembershipSnapshot, authorization *MasterKeyRetirementAuthorization) (MasterKeyRetirement, error) {
	var (
		normalized MembershipSnapshot
		liveDigest string
	)
	if membership != nil {
		var err error
		normalized, liveDigest, err = normalizeRetirementMembership(*membership)
		if err != nil {
			return MasterKeyRetirement{}, err
		}
		if normalized.LocalNodeID != "" && req.NodeID != normalized.LocalNodeID {
			return MasterKeyRetirement{}, fmt.Errorf("attestation node %q does not match authoritative local node %q", req.NodeID, normalized.LocalNodeID)
		}
	}
	if req.Epoch <= 0 || req.AttestationSequence <= 0 || !validRetirementID(req.NodeID) || !validRetirementID(req.BootID) || !validRetirementKeyID(req.ActiveKeyID) {
		return MasterKeyRetirement{}, errors.New("invalid master-key retirement attestation identity")
	}
	if err := validRetirementTime(req.AttestedAt); err != nil {
		return MasterKeyRetirement{}, fmt.Errorf("attestation time: %w", err)
	}
	if err := validateRetirementAuthorization(authorization, "update"); err != nil {
		return MasterKeyRetirement{}, err
	}
	if err := validateRetirementStatus(req.Status); err != nil {
		return MasterKeyRetirement{}, err
	}
	current, err := LoadMasterKeyRetirement(ctx, db)
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	if current.Epoch != req.Epoch || current.State != MasterKeyRetirementFenced || req.ActiveKeyID != current.ReplacementKeyID || req.AttestedAt.Before(current.FencedAt) {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementConflict
	}
	if membership != nil {
		if current.MembershipDigest != liveDigest || !sameStrings(current.Membership, normalized.MemberIDs) {
			return MasterKeyRetirement{}, fmt.Errorf("%w: barrier membership %s does not match authoritative membership", ErrMasterKeyRetirementConflict, current.MembershipDigest)
		}
	}
	for _, member := range current.Membership {
		if member == req.NodeID {
			goto memberFound
		}
	}
	return MasterKeyRetirement{}, errors.New("attestation node is not in barrier membership")
memberFound:
	for _, attestation := range current.Attestations {
		if attestation.NodeID != req.NodeID && attestation.BootID == req.BootID {
			return MasterKeyRetirement{}, errors.New("attestation boot ID is already used by another member")
		}
		if attestation.NodeID == req.NodeID {
			if req.AttestationSequence < attestation.AttestationSequence || req.AttestationSequence == attestation.AttestationSequence && !sameAttestation(attestation, req) {
				return MasterKeyRetirement{}, errors.New("stale or conflicting master-key retirement attestation")
			}
			if req.AttestationSequence == attestation.AttestationSequence {
				if err := retirementReplayAuthorization(ctx, db, authorization, "update", req.AttestedAt); err != nil {
					return MasterKeyRetirement{}, err
				}
				return current, nil
			}
		}
	}
	requestID := retirementRequestID("attest", req.Epoch, req.NodeID, req.BootID, req.ActiveKeyID, req.AttestationSequence, req.AttestedAt.UnixMilli(), req.Status.OldReferences, req.Status.NonActiveReferences, req.Status.LegacyReferences, req.Status.TamperReferences, req.Status.OIDCReferences, req.Status.DCRReferences, req.Status.UpstreamReferences, req.Status.PasskeyEnabled, req.Status.PasskeyReferences)
	sql := `UPDATE master_key_retirement_members SET attestation_state='attested', attestation_sequence=?, boot_id=?, active_key_id=?, attested_at_unix_ms=?, old_references=?, non_active_references=?, legacy_references=?, tamper_references=?, oidc_references=?, dcr_references=?, upstream_references=?, passkey_enabled=?, passkey_references=? WHERE epoch=? AND node_id=? AND attestation_sequence < ? AND NOT EXISTS (SELECT 1 FROM master_key_retirement_members WHERE epoch=? AND node_id<>? AND boot_id=?) AND (SELECT state FROM master_key_retirement_barrier WHERE barrier_id=1 AND epoch=?)='fenced'`
	args := []any{req.AttestationSequence, req.BootID, req.ActiveKeyID, req.AttestedAt.UnixMilli(), req.Status.OldReferences, req.Status.NonActiveReferences, req.Status.LegacyReferences, req.Status.TamperReferences, req.Status.OIDCReferences, req.Status.DCRReferences, req.Status.UpstreamReferences, boolInt(req.Status.PasskeyEnabled), req.Status.PasskeyReferences, req.Epoch, req.NodeID, req.AttestationSequence, req.Epoch, req.NodeID, req.BootID, req.Epoch}
	if membership != nil {
		sql = `UPDATE master_key_retirement_members SET attestation_state='attested', attestation_sequence=?, boot_id=?, active_key_id=?, attested_at_unix_ms=?, old_references=?, non_active_references=?, legacy_references=?, tamper_references=?, oidc_references=?, dcr_references=?, upstream_references=?, passkey_enabled=?, passkey_references=? WHERE epoch=? AND node_id=? AND attestation_sequence < ? AND NOT EXISTS (SELECT 1 FROM master_key_retirement_members WHERE epoch=? AND node_id<>? AND boot_id=?) AND (SELECT state FROM master_key_retirement_barrier WHERE barrier_id=1 AND epoch=? AND membership_digest=?)='fenced'`
		args = append(args, liveDigest)
	}
	sql, args = retirementGuardedSQLAt(sql, args, authorization, req.AttestedAt)
	response, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: requestID, SQL: sql, Args: args})
	if err != nil {
		loaded, loadErr := LoadMasterKeyRetirement(ctx, db)
		if loadErr == nil && loaded.State == MasterKeyRetirementFenced && attestationMatches(loaded, req) && retirementReplayAuthorization(ctx, db, authorization, "update", req.AttestedAt) == nil {
			if membership == nil || (loaded.MembershipDigest == liveDigest && sameStrings(loaded.Membership, normalized.MemberIDs)) {
				return loaded, nil
			}
		}
		return MasterKeyRetirement{}, err
	}
	if authorization != nil && !retirementMutationApplied(response, 1) {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementConflict
	}
	loaded, err := LoadMasterKeyRetirement(ctx, db)
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	if loaded.State != MasterKeyRetirementFenced || !attestationMatches(loaded, req) {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementConflict
	}
	return loaded, nil
}

func ReadyMasterKeyRetirement(ctx context.Context, db Database, epoch int64, now time.Time) (MasterKeyRetirement, error) {
	return readyMasterKeyRetirement(ctx, db, epoch, now, nil, nil)
}

// ReadyMasterKeyRetirementGuarded revalidates API-key authority inside the
// same Rhiza mutation as the ready transition.
func ReadyMasterKeyRetirementGuarded(ctx context.Context, db Database, epoch int64, now time.Time, authorization MasterKeyRetirementAuthorization) (MasterKeyRetirement, error) {
	return readyMasterKeyRetirement(ctx, db, epoch, now, nil, &authorization)
}

// ReadyMasterKeyRetirementWithMembership verifies live steady-state membership
// matches the fenced barrier before completing the retirement epoch.
func ReadyMasterKeyRetirementWithMembership(ctx context.Context, db Database, epoch int64, now time.Time, membership MembershipSnapshot) (MasterKeyRetirement, error) {
	return readyMasterKeyRetirement(ctx, db, epoch, now, &membership, nil)
}

// ReadyMasterKeyRetirementGuardedWithMembership verifies live steady-state
// membership and API-key authority before completing the retirement epoch.
func ReadyMasterKeyRetirementGuardedWithMembership(ctx context.Context, db Database, epoch int64, now time.Time, membership MembershipSnapshot, authorization MasterKeyRetirementAuthorization) (MasterKeyRetirement, error) {
	return readyMasterKeyRetirement(ctx, db, epoch, now, &membership, &authorization)
}

func readyMasterKeyRetirement(ctx context.Context, db Database, epoch int64, now time.Time, membership *MembershipSnapshot, authorization *MasterKeyRetirementAuthorization) (MasterKeyRetirement, error) {
	var (
		normalized MembershipSnapshot
		liveDigest string
	)
	if membership != nil {
		var err error
		normalized, liveDigest, err = normalizeRetirementMembership(*membership)
		if err != nil {
			return MasterKeyRetirement{}, err
		}
	}
	if epoch <= 0 {
		return MasterKeyRetirement{}, errors.New("invalid master-key retirement epoch")
	}
	if err := validRetirementTime(now); err != nil {
		return MasterKeyRetirement{}, fmt.Errorf("ready time: %w", err)
	}
	if err := retirementReplayAuthorization(ctx, db, authorization, "update", now); err != nil {
		return MasterKeyRetirement{}, err
	}
	if err := validateRetirementAuthorization(authorization, "update"); err != nil {
		return MasterKeyRetirement{}, err
	}
	current, err := LoadMasterKeyRetirement(ctx, db)
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	if current.Epoch != epoch {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementConflict
	}
	if current.State == MasterKeyRetirementReady {
		if err := retirementReplayAuthorization(ctx, db, authorization, "update", now); err != nil {
			return MasterKeyRetirement{}, err
		}
		return current, nil
	}
	if membership != nil {
		if current.MembershipDigest != liveDigest || !sameStrings(current.Membership, normalized.MemberIDs) {
			return MasterKeyRetirement{}, fmt.Errorf("%w: barrier membership %s does not match authoritative membership", ErrMasterKeyRetirementConflict, current.MembershipDigest)
		}
	}
	if current.State != MasterKeyRetirementFenced || now.Before(current.FencedAt) || !readyAttestations(current, now) {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementConflict
	}
	expectedDigest := current.MembershipDigest
	if membership != nil {
		expectedDigest = liveDigest
	}
	requestID := retirementRequestID("ready", epoch, current.OldKeyID, current.ReplacementKeyID, current.MembershipDigest, now.UnixMilli())
	predicate := `EXISTS (SELECT 1 FROM master_key_retirement_barrier WHERE barrier_id=1 AND epoch=? AND membership_digest=? AND state='fenced') AND (SELECT COUNT(*) FROM master_key_retirement_members WHERE epoch=? AND attestation_state='attested')=(SELECT COUNT(*) FROM master_key_retirement_members WHERE epoch=?) AND (SELECT COUNT(DISTINCT boot_id) FROM master_key_retirement_members WHERE epoch=? AND attestation_state='attested')=(SELECT COUNT(*) FROM master_key_retirement_members WHERE epoch=?) AND NOT EXISTS (SELECT 1 FROM master_key_retirement_members WHERE epoch=? AND (active_key_id <> (SELECT replacement_key_id FROM master_key_retirement_barrier WHERE barrier_id=1) OR old_references <> 0 OR non_active_references <> 0 OR legacy_references <> 0 OR tamper_references <> 0 OR oidc_references <> 0 OR dcr_references <> 0 OR upstream_references <> 0 OR passkey_references <> 0 OR attested_at_unix_ms < (SELECT fenced_at_unix_ms FROM master_key_retirement_barrier WHERE barrier_id=1) OR attested_at_unix_ms > ?))`
	predicateArgs := []any{epoch, expectedDigest, epoch, epoch, epoch, epoch, epoch, now.UnixMilli()}
	sql := `UPDATE master_key_retirement_barrier SET state='ready', ready_at_unix_ms=? WHERE barrier_id=1 AND ` + predicate
	args := append([]any{now.UnixMilli()}, predicateArgs...)
	statements := make([]rhiza.SQLStatement, 0, 2)
	if authorization != nil {
		event, eventErr := retirementAuditStatement(*authorization, requestID, "master_key_retirement.ready", "ready", epoch, now, predicate, predicateArgs...)
		if eventErr != nil {
			return MasterKeyRetirement{}, eventErr
		}
		statements = append(statements, event)
	}
	sql, args = retirementGuardedSQLAt(sql, args, authorization, now)
	statements = append(statements, rhiza.SQLStatement{SQL: sql, Args: args})
	statements = append(statements, rhiza.SQLStatement{SQL: retirementReadyGenerationSQL, Args: []any{epoch}})
	response, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: requestID, Statements: statements})
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	if authorization != nil && !retirementMutationApplied(response, 2) {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementConflict
	}
	result, err := LoadMasterKeyRetirement(ctx, db)
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	if result.State != MasterKeyRetirementReady {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementConflict
	}
	return result, nil
}

// AcknowledgeMasterKeyRetirementArchival re-proves that the exact ready
// barrier crossed Rhiza's before-ack durability boundary. It performs one
// inert, guarded write with a fresh request ID: a cached receipt would only
// prove an earlier boundary, while a committed no-op write proves the archive
// now holds the ready transition and every rewrap mutation that preceded it.
// The acknowledgment names the generation instead of the singleton barrier, so
// a later epoch cannot retract it; a generation that never reached ready, or an
// unavailable archive, fails closed.
func AcknowledgeMasterKeyRetirementArchival(ctx context.Context, db Database, epoch int64) error {
	if IsNilDatabase(db) {
		return errors.New("master-key retirement database is required")
	}
	if epoch <= 0 {
		return errors.New("invalid master-key retirement epoch")
	}
	// The acknowledgment names one generation. A generation that never reached
	// ready has nothing to acknowledge, and a foreign epoch must fail closed
	// instead of writing an inert no-op against another generation's row.
	if _, err := loadRetirementGeneration(ctx, db, epoch); err != nil {
		return err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return fmt.Errorf("generate master-key retirement archival acknowledgment ID: %w", err)
	}
	requestID := retirementRequestID("archive", epoch, base64.RawURLEncoding.EncodeToString(nonce))
	one := int64(1)
	response, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: requestID, Statements: []rhiza.SQLStatement{{
		SQL:                  `UPDATE master_key_retirement_generations SET ready_at_unix_ms=ready_at_unix_ms WHERE epoch=? AND ready_at_unix_ms IS NOT NULL`,
		Args:                 []any{epoch},
		ExpectedRowsAffected: &one,
	}}})
	if err != nil {
		return fmt.Errorf("acknowledge master-key retirement archival: %w", err)
	}
	if response.RowsAffected != 1 {
		return ErrMasterKeyRetirementConflict
	}
	return nil
}

// MasterKeyRetirementGeneration is one completed rotation. Its old key must
// never write again, and the deletion owner drops it from each keyring once
// this generation's own overlap window has elapsed (GA66-RETIRE-001,
// GA66-RETIRE-002).
type MasterKeyRetirementGeneration struct {
	Epoch            int64
	OldKeyID         string
	ReplacementKeyID string
	ReadyAt          time.Time
}

// LoadMasterKeyRetirementGenerations returns every generation whose retirement
// completed, oldest first. The removal receipt is deliberately not a filter:
// each node keeps its own keyring, so a member that has not yet dropped the
// retired key must still see the obligation.
func LoadMasterKeyRetirementGenerations(ctx context.Context, db Database) ([]MasterKeyRetirementGeneration, error) {
	if IsNilDatabase(db) {
		return nil, errors.New("master-key retirement database is required")
	}
	result, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT epoch, old_key_id, replacement_key_id, ready_at_unix_ms FROM master_key_retirement_generations WHERE ready_at_unix_ms IS NOT NULL ORDER BY epoch`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return nil, err
	}
	generations := make([]MasterKeyRetirementGeneration, 0, len(result.Rows))
	for _, row := range result.Rows {
		generation, err := decodeRetirementGeneration(row)
		if err != nil {
			return nil, err
		}
		generations = append(generations, generation)
	}
	return generations, nil
}

// MasterKeyRetirementProhibitsWriter reports whether keyID names the old key of
// a generation whose retirement completed. Such a key must never acquire new
// ciphertext references again, including while a later epoch is prepared or
// aborted, because ciphertext sealed under it would outlive its deletion.
func MasterKeyRetirementProhibitsWriter(ctx context.Context, db Database, keyID string) (bool, error) {
	if IsNilDatabase(db) {
		return false, errors.New("master-key retirement database is required")
	}
	if !validRetirementKeyID(keyID) {
		return false, errors.New("invalid master-key retirement writer key ID")
	}
	result, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT 1 FROM master_key_retirement_generations WHERE old_key_id=? AND ready_at_unix_ms IS NOT NULL LIMIT 1`, Args: []any{keyID}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return false, err
	}
	if len(result.Rows) == 0 {
		return false, nil
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 1 || result.Rows[0][0] != int64(1) {
		return false, errors.New("invalid master-key retirement writer prohibition result")
	}
	return true, nil
}

// MarkMasterKeyRetirementGenerationRemoved records that this generation's
// retired key was deleted under its overlap window. It is idempotent: every
// node runs the deletion owner against its own keyring.
func MarkMasterKeyRetirementGenerationRemoved(ctx context.Context, db Database, epoch int64, now time.Time) error {
	if IsNilDatabase(db) {
		return errors.New("master-key retirement database is required")
	}
	if epoch <= 0 {
		return errors.New("invalid master-key retirement epoch")
	}
	if err := validRetirementTime(now); err != nil {
		return fmt.Errorf("removal time: %w", err)
	}
	_, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: retirementRequestID("removed", epoch, now.UnixMilli()), SQL: `UPDATE master_key_retirement_generations SET removed_at_unix_ms=? WHERE epoch=? AND ready_at_unix_ms IS NOT NULL AND removed_at_unix_ms IS NULL`, Args: []any{now.UnixMilli(), epoch}})
	return err
}

func decodeRetirementGeneration(row []any) (MasterKeyRetirementGeneration, error) {
	if len(row) != 4 {
		return MasterKeyRetirementGeneration{}, errors.New("invalid master-key retirement generation row")
	}
	epoch, ok := row[0].(int64)
	if !ok || epoch <= 0 {
		return MasterKeyRetirementGeneration{}, errors.New("invalid master-key retirement generation epoch")
	}
	generation := MasterKeyRetirementGeneration{Epoch: epoch}
	if generation.OldKeyID, ok = row[1].(string); !ok || !validRetirementKeyID(generation.OldKeyID) {
		return MasterKeyRetirementGeneration{}, errors.New("invalid master-key retirement generation old key")
	}
	if generation.ReplacementKeyID, ok = row[2].(string); !ok || !validRetirementKeyID(generation.ReplacementKeyID) || generation.ReplacementKeyID == generation.OldKeyID {
		return MasterKeyRetirementGeneration{}, errors.New("invalid master-key retirement generation replacement key")
	}
	ready, err := retirementTime(row[3], true)
	if err != nil {
		return MasterKeyRetirementGeneration{}, err
	}
	generation.ReadyAt = ready
	return generation, nil
}

func loadRetirementGeneration(ctx context.Context, db Database, epoch int64) (MasterKeyRetirementGeneration, error) {
	result, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT epoch, old_key_id, replacement_key_id, ready_at_unix_ms FROM master_key_retirement_generations WHERE epoch=? AND ready_at_unix_ms IS NOT NULL`, Args: []any{epoch}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return MasterKeyRetirementGeneration{}, err
	}
	if len(result.Rows) == 0 {
		return MasterKeyRetirementGeneration{}, ErrMasterKeyRetirementConflict
	}
	if len(result.Rows) != 1 {
		return MasterKeyRetirementGeneration{}, errors.New("invalid master-key retirement generation row")
	}
	return decodeRetirementGeneration(result.Rows[0])
}

func AbortMasterKeyRetirement(ctx context.Context, db Database, epoch int64, now time.Time) (MasterKeyRetirement, error) {
	return abortMasterKeyRetirement(ctx, db, epoch, now, nil, nil)
}

// AbortMasterKeyRetirementGuarded revalidates API-key authority inside the
// same Rhiza mutation as the abort transition.
func AbortMasterKeyRetirementGuarded(ctx context.Context, db Database, epoch int64, now time.Time, authorization MasterKeyRetirementAuthorization) (MasterKeyRetirement, error) {
	return abortMasterKeyRetirement(ctx, db, epoch, now, nil, &authorization)
}

// AbortMasterKeyRetirementWithMembership validates that no membership
// transition is active and that the caller belongs to a valid membership
// snapshot, while still permitting abort when live membership drifted from the
// barrier's pinned membership.
func AbortMasterKeyRetirementWithMembership(ctx context.Context, db Database, epoch int64, now time.Time, membership MembershipSnapshot) (MasterKeyRetirement, error) {
	return abortMasterKeyRetirement(ctx, db, epoch, now, &membership, nil)
}

// AbortMasterKeyRetirementGuardedWithMembership validates steady-state
// membership (allowing post-drift abort without deleting evidence) and API-key
// authority before aborting the retirement epoch.
func AbortMasterKeyRetirementGuardedWithMembership(ctx context.Context, db Database, epoch int64, now time.Time, membership MembershipSnapshot, authorization MasterKeyRetirementAuthorization) (MasterKeyRetirement, error) {
	return abortMasterKeyRetirement(ctx, db, epoch, now, &membership, &authorization)
}

func abortMasterKeyRetirement(ctx context.Context, db Database, epoch int64, now time.Time, membership *MembershipSnapshot, authorization *MasterKeyRetirementAuthorization) (MasterKeyRetirement, error) {
	if membership != nil {
		if _, _, err := normalizeRetirementMembership(*membership); err != nil {
			return MasterKeyRetirement{}, err
		}
	}
	if epoch <= 0 {
		return MasterKeyRetirement{}, errors.New("invalid master-key retirement epoch")
	}
	if err := validRetirementTime(now); err != nil {
		return MasterKeyRetirement{}, fmt.Errorf("abort time: %w", err)
	}
	if err := retirementReplayAuthorization(ctx, db, authorization, "delete", now); err != nil {
		return MasterKeyRetirement{}, err
	}
	if err := validateRetirementAuthorization(authorization, "delete"); err != nil {
		return MasterKeyRetirement{}, err
	}
	current, err := LoadMasterKeyRetirement(ctx, db)
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	if current.Epoch != epoch {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementConflict
	}
	if current.State == MasterKeyRetirementAborted {
		if err := retirementReplayAuthorization(ctx, db, authorization, "delete", now); err != nil {
			return MasterKeyRetirement{}, err
		}
		return current, nil
	}
	if current.State == MasterKeyRetirementReady {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementConflict
	}
	if now.Before(current.PreparedAt) {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementConflict
	}
	requestID := retirementRequestID("abort", epoch, current.OldKeyID, current.ReplacementKeyID, current.MembershipDigest, now.UnixMilli())
	sql := `UPDATE master_key_retirement_barrier SET state='aborted', aborted_at_unix_ms=? WHERE barrier_id=1 AND epoch=? AND state IN ('prepared','fenced')`
	args := []any{now.UnixMilli(), epoch}
	statements := make([]rhiza.SQLStatement, 0, 2)
	if authorization != nil {
		event, eventErr := retirementAuditStatement(*authorization, requestID, "master_key_retirement.aborted", "abort", epoch, now, `EXISTS (SELECT 1 FROM master_key_retirement_barrier WHERE barrier_id=1 AND epoch=? AND state IN ('prepared','fenced'))`, epoch)
		if eventErr != nil {
			return MasterKeyRetirement{}, eventErr
		}
		statements = append(statements, event)
	}
	sql, args = retirementGuardedSQLAt(sql, args, authorization, now)
	statements = append(statements, rhiza.SQLStatement{SQL: sql, Args: args})
	response, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: requestID, Statements: statements})
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	if authorization != nil && !retirementMutationApplied(response, 2) {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementConflict
	}
	result, err := LoadMasterKeyRetirement(ctx, db)
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	if result.State != MasterKeyRetirementAborted {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementConflict
	}
	return result, nil
}

func LoadMasterKeyRetirement(ctx context.Context, db Database) (MasterKeyRetirement, error) {
	if IsNilDatabase(db) {
		return MasterKeyRetirement{}, errors.New("master-key retirement database is required")
	}
	result, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT epoch, old_key_id, replacement_key_id, membership_digest, state, prepared_at_unix_ms, fenced_at_unix_ms, ready_at_unix_ms, aborted_at_unix_ms FROM master_key_retirement_barrier WHERE barrier_id=1`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	if len(result.Rows) == 0 {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementNotPrepared
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 9 {
		return MasterKeyRetirement{}, errors.New("invalid master-key retirement barrier row")
	}
	barrier, err := decodeRetirementBarrier(result.Rows[0])
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	epoch := barrier.Epoch
	members, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT node_id, attestation_state, attestation_sequence, boot_id, active_key_id, attested_at_unix_ms, old_references, non_active_references, legacy_references, tamper_references, oidc_references, dcr_references, upstream_references, passkey_enabled, passkey_references FROM master_key_retirement_members WHERE epoch=? ORDER BY node_id`, Args: []any{epoch}, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	return assembleRetirementMembers(barrier, members.Rows)
}

// LoadMasterKeyRetirementGuarded reads the barrier and its captured members
// in one linearizable query gated by a fixed Secrets:read API-key predicate.
// AuthorizedAt is the operation timestamp used for key expiry.
func LoadMasterKeyRetirementGuarded(ctx context.Context, db Database, authorization MasterKeyRetirementAuthorization) (MasterKeyRetirement, error) {
	if IsNilDatabase(db) {
		return MasterKeyRetirement{}, errors.New("master-key retirement database is required")
	}
	if err := validateRetirementAuthorization(&authorization, "read"); err != nil || validRetirementTime(authorization.AuthorizedAt) != nil {
		return MasterKeyRetirement{}, errors.New("invalid master-key retirement authorization")
	}
	result, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT b.epoch, b.old_key_id, b.replacement_key_id, b.membership_digest, b.state, b.prepared_at_unix_ms, b.fenced_at_unix_ms, b.ready_at_unix_ms, b.aborted_at_unix_ms, m.node_id, m.attestation_state, m.attestation_sequence, m.boot_id, m.active_key_id, m.attested_at_unix_ms, m.old_references, m.non_active_references, m.legacy_references, m.tamper_references, m.oidc_references, m.dcr_references, m.upstream_references, m.passkey_enabled, m.passkey_references FROM master_key_retirement_barrier b LEFT JOIN master_key_retirement_members m ON m.epoch=b.epoch WHERE b.barrier_id=1 AND ` + retirementAuthorizationPredicate() + ` ORDER BY m.node_id`, Args: retirementAuthorizationArgs(authorization, authorization.AuthorizedAt), Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	if len(result.Rows) == 0 {
		return MasterKeyRetirement{}, ErrMasterKeyRetirementNotPrepared
	}
	barrier, err := decodeRetirementBarrier(result.Rows[0][:9])
	if err != nil {
		return MasterKeyRetirement{}, err
	}
	members := make([][]any, 0, len(result.Rows))
	for _, row := range result.Rows {
		if len(row) != 24 {
			return MasterKeyRetirement{}, errors.New("invalid master-key retirement guarded row")
		}
		if row[9] != nil {
			members = append(members, row[9:])
		}
	}
	return assembleRetirementMembers(barrier, members)
}

func decodeRetirementBarrier(row []any) (MasterKeyRetirement, error) {
	if len(row) != 9 {
		return MasterKeyRetirement{}, errors.New("invalid master-key retirement barrier row")
	}
	epoch, ok := row[0].(int64)
	if !ok {
		return MasterKeyRetirement{}, errors.New("invalid master-key retirement epoch")
	}
	barrier := MasterKeyRetirement{Epoch: epoch}
	if barrier.OldKeyID, ok = row[1].(string); !ok || !validRetirementKeyID(barrier.OldKeyID) {
		return MasterKeyRetirement{}, errors.New("invalid master-key retirement old key")
	}
	if barrier.ReplacementKeyID, ok = row[2].(string); !ok || !validRetirementKeyID(barrier.ReplacementKeyID) || barrier.ReplacementKeyID == barrier.OldKeyID {
		return MasterKeyRetirement{}, errors.New("invalid master-key retirement replacement key")
	}
	if barrier.MembershipDigest, ok = row[3].(string); !ok || !validRetirementDigest(barrier.MembershipDigest) {
		return MasterKeyRetirement{}, errors.New("invalid master-key retirement membership digest")
	}
	if barrier.State, ok = row[4].(string); !ok || !validRetirementState(barrier.State) {
		return MasterKeyRetirement{}, errors.New("invalid master-key retirement state")
	}
	var err error
	if barrier.PreparedAt, err = retirementTime(row[5], true); err != nil {
		return MasterKeyRetirement{}, err
	}
	if barrier.FencedAt, err = retirementTime(row[6], false); err != nil {
		return MasterKeyRetirement{}, err
	}
	if barrier.ReadyAt, err = retirementTime(row[7], false); err != nil {
		return MasterKeyRetirement{}, err
	}
	if barrier.AbortedAt, err = retirementTime(row[8], false); err != nil {
		return MasterKeyRetirement{}, err
	}
	return barrier, nil
}

func assembleRetirementMembers(barrier MasterKeyRetirement, members [][]any) (MasterKeyRetirement, error) {
	if !validStoredRetirementMemberCount(len(members)) {
		return MasterKeyRetirement{}, fmt.Errorf("master-key retirement membership has %d rows, want 1 or %d..%d", len(members), minManagedMembershipMembers, maxManagedMembershipMembers)
	}
	barrier.Membership = make([]string, 0, len(members))
	barrier.Attestations = make([]MasterKeyRetirementAttestation, 0, len(members))
	seenMembers := make(map[string]struct{}, len(members))
	for _, member := range members {
		attestation, err := decodeRetirementMember(member)
		if err != nil {
			return MasterKeyRetirement{}, err
		}
		if _, exists := seenMembers[attestation.NodeID]; exists {
			return MasterKeyRetirement{}, errors.New("master-key retirement membership contains duplicate node IDs")
		}
		seenMembers[attestation.NodeID] = struct{}{}
		barrier.Membership = append(barrier.Membership, attestation.NodeID)
		if attestation.StatusOldState {
			barrier.Attestations = append(barrier.Attestations, attestation.MasterKeyRetirementAttestation)
		}
	}
	if retirementMembershipDigest(barrier.Membership) != barrier.MembershipDigest {
		return MasterKeyRetirement{}, errors.New("master-key retirement membership digest mismatch")
	}
	return barrier, nil
}

// retirementMemberDecode is kept private so malformed replicated rows fail
// closed at the storage boundary instead of being treated as safe evidence.
type retirementMemberDecode struct {
	MasterKeyRetirementAttestation
	StatusOldState bool
}

func decodeRetirementMember(row []any) (retirementMemberDecode, error) {
	if len(row) != 15 {
		return retirementMemberDecode{}, errors.New("invalid master-key retirement member row")
	}
	node, nodeOK := row[0].(string)
	state, stateOK := row[1].(string)
	sequence, sequenceOK := row[2].(int64)
	boot, bootOK := row[3].(string)
	active, activeOK := row[4].(string)
	if !nodeOK || !validRetirementID(node) || !stateOK || (state != "pending" && state != "attested") || !sequenceOK || sequence < 0 || !bootOK || !activeOK {
		return retirementMemberDecode{}, errors.New("invalid master-key retirement member identity")
	}
	attestation := retirementMemberDecode{MasterKeyRetirementAttestation: MasterKeyRetirementAttestation{NodeID: node}}
	if state == "pending" {
		if sequence != 0 || boot != "" || active != "" || row[5] != nil {
			return retirementMemberDecode{}, errors.New("invalid pending master-key retirement attestation")
		}
		for _, value := range row[6:] {
			count, ok := value.(int64)
			if !ok || count != 0 {
				return retirementMemberDecode{}, errors.New("invalid pending master-key retirement status")
			}
		}
		return attestation, nil
	}
	if sequence <= 0 || !validRetirementID(boot) || !validRetirementKeyID(active) {
		return retirementMemberDecode{}, errors.New("invalid attested master-key retirement identity")
	}
	attestation.BootID, attestation.ActiveKeyID = boot, active
	when, err := retirementTime(row[5], true)
	if err != nil {
		return retirementMemberDecode{}, err
	}
	attestation.AttestedAt = when
	values := make([]int64, 0, 9)
	for _, value := range row[6:] {
		count, ok := value.(int64)
		if !ok || count < 0 {
			return retirementMemberDecode{}, errors.New("invalid master-key retirement status count")
		}
		values = append(values, count)
	}
	passkeyEnabled := values[7]
	if passkeyEnabled != 0 && passkeyEnabled != 1 {
		return retirementMemberDecode{}, errors.New("invalid master-key retirement passkey state")
	}
	attestation.AttestationSequence = sequence
	attestation.Status = MasterKeyRetirementStatus{OldReferences: values[0], NonActiveReferences: values[1], LegacyReferences: values[2], TamperReferences: values[3], OIDCReferences: values[4], DCRReferences: values[5], UpstreamReferences: values[6], PasskeyEnabled: passkeyEnabled == 1, PasskeyReferences: values[8]}
	attestation.StatusOldState = true
	return attestation, nil
}

func readyAttestations(barrier MasterKeyRetirement, now time.Time) bool {
	if !validStoredRetirementMemberCount(len(barrier.Membership)) || len(barrier.Attestations) != len(barrier.Membership) {
		return false
	}
	seen := make(map[string]struct{}, len(barrier.Attestations))
	for _, attestation := range barrier.Attestations {
		if _, exists := seen[attestation.BootID]; exists || attestation.BootID == "" || attestation.ActiveKeyID != barrier.ReplacementKeyID || attestation.AttestedAt.Before(barrier.FencedAt) || attestation.AttestedAt.After(now) || attestation.Status.OldReferences != 0 || attestation.Status.NonActiveReferences != 0 || attestation.Status.LegacyReferences != 0 || attestation.Status.TamperReferences != 0 || attestation.Status.OIDCReferences != 0 || attestation.Status.DCRReferences != 0 || attestation.Status.UpstreamReferences != 0 || attestation.Status.PasskeyReferences != 0 {
			return false
		}
		seen[attestation.BootID] = struct{}{}
	}
	return true
}

func validRetirementDigest(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && base64.RawURLEncoding.EncodeToString(decoded) == value
}

func normalizeMemberIDs(memberIDs, expected []string) ([]string, error) {
	if len(memberIDs) > 0 && len(expected) > 0 && !sameStrings(memberIDs, expected) {
		return nil, errors.New("MemberIDs and ExpectedNodeIDs differ")
	}
	if len(memberIDs) == 0 {
		memberIDs = expected
	}
	if !validRetirementMemberCount(len(memberIDs)) {
		return nil, errors.New("master-key retirement requires exactly one or three members")
	}
	copyIDs := append([]string(nil), memberIDs...)
	sort.Strings(copyIDs)
	for i, id := range copyIDs {
		if !validRetirementID(id) || (i > 0 && copyIDs[i-1] == id) {
			return nil, errors.New("master-key retirement membership must contain distinct valid node IDs")
		}
	}
	return copyIDs, nil
}

func validRetirementMemberCount(count int) bool {
	return count == 1 || count == masterKeyRetirementHAMemberCount
}

func validManagedRetirementMemberCount(count int) bool {
	return count >= minManagedMembershipMembers && count <= maxManagedMembershipMembers
}

func validStoredRetirementMemberCount(count int) bool {
	return count == 1 || validManagedRetirementMemberCount(count)
}

func normalizeRetirementMembership(membership MembershipSnapshot) (MembershipSnapshot, string, error) {
	normalized, err := membership.Normalize()
	if err != nil {
		if errors.Is(err, ErrManagedMembershipTransitionActive) {
			return MembershipSnapshot{}, "", fmt.Errorf("%w: %w", ErrMasterKeyRetirementTransitionActive, err)
		}
		return MembershipSnapshot{}, "", err
	}
	return normalized, canonicalTopologyDigest(normalized.MemberIDs), nil
}

func samePreparation(current MasterKeyRetirement, req MasterKeyRetirementPrepareRequest, members []string, digest string) bool {
	return current.Epoch == req.Epoch && current.OldKeyID == req.OldKeyID && current.ReplacementKeyID == req.ReplacementKeyID && current.MembershipDigest == digest && sameStrings(current.Membership, members)
}

func attestationMatches(barrier MasterKeyRetirement, req MasterKeyRetirementAttestationRequest) bool {
	for _, attestation := range barrier.Attestations {
		if attestation.NodeID == req.NodeID {
			return sameAttestation(attestation, req)
		}
	}
	return false
}

func sameAttestation(attestation MasterKeyRetirementAttestation, req MasterKeyRetirementAttestationRequest) bool {
	return attestation.NodeID == req.NodeID && attestation.BootID == req.BootID && attestation.ActiveKeyID == req.ActiveKeyID && attestation.AttestationSequence == req.AttestationSequence && attestation.AttestedAt.Equal(req.AttestedAt.UTC().Truncate(time.Millisecond)) && attestation.Status == req.Status
}

func validateRetirementStatus(status MasterKeyRetirementStatus) error {
	if status.OldReferences < 0 || status.NonActiveReferences < 0 || status.LegacyReferences < 0 || status.TamperReferences < 0 || status.OIDCReferences < 0 || status.DCRReferences < 0 || status.UpstreamReferences < 0 || status.PasskeyReferences < 0 {
		return errors.New("master-key retirement status counts must be non-negative")
	}
	if !status.PasskeyEnabled && status.PasskeyReferences != 0 {
		return errors.New("passkey-disabled attestation must report zero passkey references")
	}
	if status.OldReferences != 0 || status.NonActiveReferences != 0 || status.LegacyReferences != 0 || status.TamperReferences != 0 || status.OIDCReferences != 0 || status.DCRReferences != 0 || status.UpstreamReferences != 0 || status.PasskeyReferences != 0 {
		return errors.New("master-key retirement attestation has non-zero references")
	}
	return nil
}

func validRetirementID(value string) bool {
	if len(value) == 0 || len(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, ch := range value {
		if !(ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '.' || ch == '_' || ch == ':' || ch == '-') {
			return false
		}
	}
	return true
}

func validRetirementKeyID(value string) bool {
	if len(value) == 0 || len(value) > 64 || strings.TrimSpace(value) != value {
		return false
	}
	for _, ch := range value {
		if !(ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '.' || ch == '_' || ch == '-') {
			return false
		}
	}
	return true
}

func validRetirementState(state string) bool {
	return state == MasterKeyRetirementPrepared || state == MasterKeyRetirementFenced || state == MasterKeyRetirementReady || state == MasterKeyRetirementAborted
}

func validRetirementTime(value time.Time) error {
	if value.IsZero() || value.UnixMilli() < 0 {
		return errors.New("must be a non-zero non-negative time")
	}
	return nil
}

func retirementTime(value any, required bool) (time.Time, error) {
	if value == nil {
		if required {
			return time.Time{}, errors.New("required timestamp is NULL")
		}
		return time.Time{}, nil
	}
	millis, ok := value.(int64)
	if !ok || millis < 0 {
		return time.Time{}, errors.New("invalid master-key retirement timestamp")
	}
	return time.UnixMilli(millis).UTC(), nil
}

func retirementMembershipDigest(members []string) string {
	input := strings.Join(members, "\x00")
	digest := sha256.Sum256([]byte(input))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func retirementRequestID(operation string, values ...any) string {
	var input strings.Builder
	input.WriteString(operation)
	for _, value := range values {
		fmt.Fprintf(&input, "\x00%v", value)
	}
	digest := sha256.Sum256([]byte(input.String()))
	return "master-key-retirement/" + operation + "/" + base64.RawURLEncoding.EncodeToString(digest[:16])
}

func sameStrings(a, b []string) bool {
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

func boolInt(value bool) int64 {
	if value {
		return 1
	}
	return 0
}

func validateRetirementAuthorization(authorization *MasterKeyRetirementAuthorization, expectedRight string) error {
	if authorization == nil {
		return nil
	}
	if !validRetirementID(authorization.KeyName) || !validRetirementDigest(authorization.KeyDigest) || authorization.Group != "Secrets" || authorization.Right != expectedRight {
		return errors.New("invalid master-key retirement authorization")
	}
	return nil
}

func validRetirementAuthorizationGroup(group string) bool {
	switch group {
	case "Blacklist", "Clients", "Events", "Generic", "Groups", "Roles", "Secrets", "Sessions", "Scopes", "UserAttributes", "Users", "Pam", "AuthProviders", "ApiKeys":
		return true
	default:
		return false
	}
}

func validRetirementAuthorizationRight(right string) bool {
	return right == "read" || right == "create" || right == "update" || right == "delete"
}

func retirementAuthorizationPredicate() string {
	return `EXISTS (SELECT 1 FROM api_keys k JOIN api_key_access a ON a.key_name=k.name WHERE k.name=? AND k.secret_digest=? AND (k.expires_at_unix_ms IS NULL OR k.expires_at_unix_ms >= ?) AND a.group_name=? AND a.right_name=?)`
}

func retirementAuthorizationArgs(authorization MasterKeyRetirementAuthorization, operationAt time.Time) []any {
	return []any{authorization.KeyName, authorization.KeyDigest, operationAt.UnixMilli(), authorization.Group, authorization.Right}
}

func retirementGuardedSQLAt(sql string, args []any, authorization *MasterKeyRetirementAuthorization, operationAt time.Time) (string, []any) {
	if authorization == nil {
		return sql, args
	}
	return sql + " AND " + retirementAuthorizationPredicate(), append(args, retirementAuthorizationArgs(*authorization, operationAt)...)
}

func retirementMutationApplied(response rhiza.ExecuteResponse, minimumRows int64) bool {
	// Rhiza's bounded receipt is the durable marker for a multi-statement
	// command. Requiring the audit plus transition effects prevents a guarded
	// no-op from being mistaken for success after an interposed transition.
	return minimumRows > 0 && response.RowsAffected >= minimumRows
}

func retirementAuditStatement(authorization MasterKeyRetirementAuthorization, requestID, eventType, action string, epoch int64, occurredAt time.Time, condition string, conditionArgs ...any) (rhiza.SQLStatement, error) {
	actorHash := audit.Pseudonym(authorization.KeyDigest, "actor", authorization.KeyName)
	targetHash := audit.Pseudonym(authorization.KeyDigest, "target", fmt.Sprintf("epoch:%d", epoch))
	event := audit.NewEvent(requestID, eventType, action, "api_key", actorHash, targetHash, occurredAt)
	condition += " AND " + retirementAuthorizationPredicate()
	conditionArgs = append(conditionArgs, retirementAuthorizationArgs(authorization, occurredAt)...)
	return event.Statement(condition, conditionArgs...)
}

func retirementReplayAuthorization(ctx context.Context, db Database, authorization *MasterKeyRetirementAuthorization, expectedRight string, operationAt time.Time) error {
	if authorization == nil {
		return nil
	}
	if IsNilDatabase(db) {
		return errors.New("master-key retirement database is required")
	}
	if err := validateRetirementAuthorization(authorization, expectedRight); err != nil {
		return err
	}
	result, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT 1 WHERE ` + retirementAuthorizationPredicate(), Args: retirementAuthorizationArgs(*authorization, operationAt), Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return err
	}
	if len(result.Rows) > 1 || len(result.Rows) == 1 && (len(result.Rows[0]) != 1 || result.Rows[0][0] != int64(1)) {
		return errors.New("invalid master-key retirement authorization result")
	}
	if len(result.Rows) == 0 {
		return ErrMasterKeyRetirementConflict
	}
	return nil
}
