package managedha

import (
	"container/list"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/managedsql"
	"github.com/mrchypark/rhiza/pkg/network"
)

const defaultMaxRequestFingerprints = 4096

type trackedRequest struct {
	requestID   string
	fingerprint [32]byte
	active      int
	retained    bool
	elem        *list.Element
}

// Database adapts a managed Host to GoAuthy's SQL and KV call contracts.
// The host must use a protocol supporting the requested operations.
type Database struct {
	host managedHost

	mu               sync.Mutex
	maxFingerprints  int
	fingerprints     map[string]*trackedRequest
	fingerprintOrder *list.List
}

type managedHost interface {
	Execute(context.Context, rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error)
	Query(context.Context, rhiza.QueryRequest) (rhiza.QueryResponse, error)
	KVGet(context.Context, rhiza.KVGetRequest) (rhiza.KVGetResponse, error)
	KVMutate(context.Context, string, rhiza.KVMutationRequest) (rhiza.KVMutationResponse, error)
	RequestStatus(context.Context, rhiza.RequestStatusRequest) (rhiza.RequestStatusResponse, error)
	RecoverRequest(context.Context, rhiza.RequestStatusRequest) (managedsql.RecoveryResult, error)
}

func NewDatabase(host *managedsql.Host) (*Database, error) {
	if host == nil {
		return nil, errors.New("managed host is required")
	}
	return &Database{host: host}, nil
}

func (db *Database) Execute(ctx context.Context, req rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	if db == nil || db.host == nil {
		return rhiza.ExecuteResponse{}, errors.New("managed host is required")
	}
	if err := rhiza.ValidateExecuteRequest(req); err != nil {
		return rhiza.ExecuteResponse{}, err
	}
	fp, err := executeRequestFingerprint(req)
	if err != nil {
		return rhiza.ExecuteResponse{}, fmt.Errorf("%w: %v", rhiza.ErrInvalidRequest, err)
	}
	elem, err := db.beginExecute(req.RequestID, fp)
	if err != nil {
		return rhiza.ExecuteResponse{}, err
	}
	resp, execErr := db.host.Execute(ctx, req)
	db.finishExecute(req.RequestID, fp, elem, execErr)
	return resp, execErr
}

func (db *Database) Query(ctx context.Context, req rhiza.QueryRequest) (rhiza.QueryResponse, error) {
	if db == nil || db.host == nil {
		return rhiza.QueryResponse{}, errors.New("managed host is required")
	}
	return db.host.Query(ctx, req)
}

func (db *Database) RequestStatus(ctx context.Context, req rhiza.RequestStatusRequest) (rhiza.RequestStatusResponse, error) {
	if db == nil || db.host == nil {
		return rhiza.RequestStatusResponse{}, errors.New("managed host is required")
	}
	return db.host.RequestStatus(ctx, req)
}

func (db *Database) ResolveExecute(ctx context.Context, req rhiza.ExecuteRequest) (rhiza.ResolveExecuteResult, error) {
	if db == nil || db.host == nil {
		return rhiza.ResolveExecuteResult{}, errors.New("managed host is required")
	}
	if err := rhiza.ValidateExecuteRequest(req); err != nil {
		return rhiza.ResolveExecuteResult{}, err
	}
	fp, err := executeRequestFingerprint(req)
	if err != nil {
		return rhiza.ResolveExecuteResult{}, fmt.Errorf("%w: %v", rhiza.ErrInvalidRequest, err)
	}
	if err := db.checkFingerprint(req.RequestID, fp); err != nil {
		return rhiza.ResolveExecuteResult{}, err
	}
	recovered, err := db.host.RecoverRequest(ctx, rhiza.RequestStatusRequest{
		Kind:      rhiza.RequestKindSQL,
		RequestID: req.RequestID,
	})
	if err != nil {
		if !errors.Is(err, rhiza.ErrCommitUnknown) {
			return rhiza.ResolveExecuteResult{}, err
		}
		if isCleanUnknownOrExpiredResolveError(ctx, err) {
			return rhiza.ResolveExecuteResult{
				State:      rhiza.ResolveExecuteUnknownOrExpired,
				Durability: rhiza.ResolveExecuteDurabilityUnknown,
			}, nil
		}
		return rhiza.ResolveExecuteResult{
			State:      rhiza.ResolveExecuteUnknownOrExpired,
			Durability: rhiza.ResolveExecuteDurabilityUnknown,
		}, err
	}
	if recovered.SQL == nil {
		return rhiza.ResolveExecuteResult{
			State:      rhiza.ResolveExecuteUnknownOrExpired,
			Durability: rhiza.ResolveExecuteDurabilityUnknown,
		}, nil
	}
	receipt := recovered.SQL.MutationReceipt
	if receipt.Slot == 0 || (receipt.Status != rhiza.MutationCommitted && receipt.Status != rhiza.MutationRejected) {
		return rhiza.ResolveExecuteResult{
			State:      rhiza.ResolveExecuteUnknownOrExpired,
			Durability: rhiza.ResolveExecuteDurabilityUnknown,
		}, fmt.Errorf("%w: invalid recovered SQL receipt (slot=%d status=%q)", rhiza.ErrCommitUnknown, receipt.Slot, receipt.Status)
	}
	if err := db.recordRetainedFingerprint(req.RequestID, fp); err != nil {
		return rhiza.ResolveExecuteResult{}, err
	}
	return rhiza.ResolveExecuteResult{
		State:      rhiza.ResolveExecuteRetained,
		Receipt:    &receipt,
		Statements: recovered.SQL.Statements,
		Durability: rhiza.ResolveExecuteDurabilityConfirmed,
	}, nil
}

func (db *Database) KVGet(ctx context.Context, req rhiza.KVGetRequest) (rhiza.KVGetResponse, error) {
	if db == nil || db.host == nil {
		return rhiza.KVGetResponse{}, errors.New("managed host is required")
	}
	return db.host.KVGet(ctx, req)
}

func (db *Database) KVCAS(ctx context.Context, req rhiza.KVMutationRequest) (rhiza.KVMutationResponse, error) {
	if db == nil || db.host == nil {
		return rhiza.KVMutationResponse{}, errors.New("managed host is required")
	}
	return db.host.KVMutate(ctx, "cas", req)
}

const unknownOrExpiredCauseText = "request original is unknown or expired"

func isCleanUnknownOrExpiredResolveError(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	if hasAmbiguousOrInfrastructureResolveSentinel(err) {
		return false
	}
	if mc, ok := managedsql.MutationErrorContext(err); ok && mc.Slot != 0 {
		return false
	}
	return isCleanCommitUnknownChain(err)
}

func hasAmbiguousOrInfrastructureResolveSentinel(err error) bool {
	return errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, rhiza.ErrDurabilityUnavailable) ||
		errors.Is(err, rhiza.ErrNotReady) ||
		errors.Is(err, rhiza.ErrQuorumUnavailable) ||
		errors.Is(err, rhiza.ErrOverloaded) ||
		errors.Is(err, rhiza.ErrVoterStateLost) ||
		errors.Is(err, rhiza.ErrVoterEnrollmentRequired) ||
		errors.Is(err, rhiza.ErrInvalidRequest) ||
		errors.Is(err, rhiza.ErrRequestConflict) ||
		errors.Is(err, sql.ErrConnDone)
}

func isCleanCommitUnknownChain(err error) bool {
	if err == nil {
		return false
	}
	if err == rhiza.ErrCommitUnknown {
		return true
	}
	if unknown, ok := err.(*network.CommitUnknownError); ok {
		if unknown == nil || unknown.Slot != 0 || unknown.RetryThroughSlot != 0 {
			return false
		}
		if unknown.Cause == nil {
			return true
		}
		return isCleanCommitUnknownCause(unknown.Cause)
	}
	if _, ok := managedsql.MutationErrorContext(err); ok {
		if inner := errors.Unwrap(err); inner != nil && err.Error() == inner.Error() {
			return isCleanCommitUnknownChain(inner)
		}
	}
	return false
}

func isCleanCommitUnknownCause(cause error) bool {
	if cause == nil {
		return true
	}
	if unknown, ok := cause.(*network.CommitUnknownError); ok {
		return isCleanCommitUnknownChain(unknown)
	}
	if multi, ok := cause.(interface{ Unwrap() []error }); ok {
		joined := multi.Unwrap()
		if len(joined) != 1 {
			return false
		}
		return isUnknownOrExpiredLeaf(joined[0])
	}
	return isUnknownOrExpiredLeaf(cause)
}

func isUnknownOrExpiredLeaf(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := err.(interface{ Unwrap() []error }); ok {
		return false
	}
	if errors.Unwrap(err) != nil {
		return false
	}
	return err.Error() == unknownOrExpiredCauseText
}

type sqlBlobArgument struct {
	Value string `json:"$rhiza_blob"`
}

func executeRequestFingerprint(req rhiza.ExecuteRequest) ([32]byte, error) {
	wire := req
	wire.RequestID = ""
	wire.Args, _ = encodeSQLArgs(req.Args)
	statementsCloned := false
	for i, statement := range req.Statements {
		args, changed := encodeSQLArgs(statement.Args)
		if !changed {
			continue
		}
		if !statementsCloned {
			wire.Statements = append([]rhiza.SQLStatement(nil), req.Statements...)
			statementsCloned = true
		}
		wire.Statements[i].Args = args
	}
	encoded, err := json.Marshal(wire)
	if err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte("rhiza/sql"))
	h.Write([]byte{0})
	h.Write(encoded)
	var fp [32]byte
	copy(fp[:], h.Sum(nil))
	return fp, nil
}

func encodeSQLArgs(args []any) ([]any, bool) {
	var result []any
	for i, arg := range args {
		if value, ok := arg.([]byte); ok {
			if result == nil {
				result = append([]any(nil), args...)
			}
			result[i] = sqlBlobArgument{Value: base64.StdEncoding.EncodeToString(value)}
		}
	}
	if result == nil {
		return args, false
	}
	return result, true
}

func (db *Database) maxFingerprintLimit() int {
	if db.maxFingerprints > 0 {
		return db.maxFingerprints
	}
	return defaultMaxRequestFingerprints
}

func (db *Database) initFingerprintsLocked() {
	if db.fingerprints == nil {
		db.fingerprints = make(map[string]*trackedRequest)
		db.fingerprintOrder = list.New()
	}
}

func (db *Database) evictOneLocked() {
	if db.fingerprintOrder == nil || db.fingerprintOrder.Len() == 0 {
		return
	}
	victim := db.fingerprintOrder.Front()
	for elem := db.fingerprintOrder.Front(); elem != nil; elem = elem.Next() {
		if elem.Value.(*trackedRequest).active == 0 {
			victim = elem
			break
		}
	}
	entry := victim.Value.(*trackedRequest)
	db.fingerprintOrder.Remove(victim)
	delete(db.fingerprints, entry.requestID)
}

func (db *Database) beginExecute(requestID string, fp [32]byte) (*list.Element, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.initFingerprintsLocked()
	if entry, ok := db.fingerprints[requestID]; ok {
		if entry.fingerprint != fp {
			return nil, rhiza.ErrRequestConflict
		}
		entry.active++
		return entry.elem, nil
	}
	if len(db.fingerprints) >= db.maxFingerprintLimit() {
		db.evictOneLocked()
	}
	entry := &trackedRequest{
		requestID:   requestID,
		fingerprint: fp,
		active:      1,
	}
	entry.elem = db.fingerprintOrder.PushBack(entry)
	db.fingerprints[requestID] = entry
	return entry.elem, nil
}

func (db *Database) finishExecute(requestID string, fp [32]byte, elem *list.Element, execErr error) {
	retained := execErr == nil || errors.Is(execErr, rhiza.ErrCommitUnknown)
	db.mu.Lock()
	defer db.mu.Unlock()
	db.initFingerprintsLocked()
	entry, ok := db.fingerprints[requestID]
	if !ok {
		if !retained {
			return
		}
		if len(db.fingerprints) >= db.maxFingerprintLimit() {
			db.evictOneLocked()
		}
		reentry := &trackedRequest{
			requestID:   requestID,
			fingerprint: fp,
			retained:    true,
		}
		reentry.elem = db.fingerprintOrder.PushBack(reentry)
		db.fingerprints[requestID] = reentry
		return
	}
	if entry.elem != elem {
		if retained && entry.fingerprint == fp {
			entry.retained = true
		}
		return
	}
	if entry.active > 0 {
		entry.active--
	}
	if retained {
		entry.retained = true
		return
	}
	if !entry.retained && entry.active == 0 {
		db.fingerprintOrder.Remove(entry.elem)
		delete(db.fingerprints, requestID)
	}
}

func (db *Database) checkFingerprint(requestID string, fp [32]byte) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	if entry, ok := db.fingerprints[requestID]; ok && entry.fingerprint != fp {
		return rhiza.ErrRequestConflict
	}
	return nil
}

func (db *Database) recordRetainedFingerprint(requestID string, fp [32]byte) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	db.initFingerprintsLocked()
	if entry, ok := db.fingerprints[requestID]; ok {
		if entry.fingerprint != fp {
			return rhiza.ErrRequestConflict
		}
		entry.retained = true
		return nil
	}
	if len(db.fingerprints) >= db.maxFingerprintLimit() {
		db.evictOneLocked()
	}
	entry := &trackedRequest{
		requestID:   requestID,
		fingerprint: fp,
		retained:    true,
	}
	entry.elem = db.fingerprintOrder.PushBack(entry)
	db.fingerprints[requestID] = entry
	return nil
}
