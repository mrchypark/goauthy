package storage

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/mrchypark/rhiza"
)

var ErrDCRSoftwareStatementTrustMismatch = errors.New("DCR software-statement trust configuration mismatch")

// EnsureDCRSoftwareStatementTrust fences the local static policy against the
// one replicated policy accepted by this standalone or exact-three database.
func EnsureDCRSoftwareStatementTrust(ctx context.Context, db Database, configDigest string, memberIDs []string) error {
	if IsNilDatabase(db) {
		return errors.New("DCR software-statement database is required")
	}
	topologyDigest, err := DCRTopologyDigest(memberIDs)
	if err != nil {
		return err
	}
	if !validDCRDigest(configDigest) {
		return errors.New("invalid DCR software-statement trust digest")
	}
	return ensureEmbeddedDCRSoftwareStatementTrust(ctx, db, configDigest, topologyDigest)
}

// EnsureDCRSoftwareStatementTrustForMembership validates the current
// membership from provider and ensures the replicated DCR trust row matches the
// immutable configDigest and current topology.
func EnsureDCRSoftwareStatementTrustForMembership(ctx context.Context, db Database, configDigest string, provider MembershipProvider) error {
	if IsNilDatabase(db) {
		return errors.New("DCR software-statement database is required")
	}
	if !validDCRDigest(configDigest) {
		return errors.New("invalid DCR software-statement trust digest")
	}
	snapshot, err := ResolveMembership(ctx, provider)
	if err != nil {
		return err
	}
	return ensureDCRSoftwareStatementTrustForNormalized(ctx, db, configDigest, snapshot)
}

// EnsureDCRSoftwareStatementTrustForSnapshot validates snapshot for steady-state
// use and ensures the replicated DCR trust row matches configDigest and
// snapshot's topology.
func EnsureDCRSoftwareStatementTrustForSnapshot(ctx context.Context, db Database, configDigest string, snapshot MembershipSnapshot) error {
	if IsNilDatabase(db) {
		return errors.New("DCR software-statement database is required")
	}
	if ctx == nil {
		return errors.New("DCR software-statement context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validDCRDigest(configDigest) {
		return errors.New("invalid DCR software-statement trust digest")
	}
	normalized, err := snapshot.Normalize()
	if err != nil {
		return err
	}
	return ensureDCRSoftwareStatementTrustForNormalized(ctx, db, configDigest, normalized)
}

func ensureEmbeddedDCRSoftwareStatementTrust(ctx context.Context, db Database, configDigest, topologyDigest string) error {
	requestID := "dcr-software-statement-trust/" + configDigest[:16] + "/" + topologyDigest[:16]
	_, err := Execute(ctx, db, rhiza.ExecuteRequest{RequestID: requestID, SQL: `INSERT INTO dcr_software_statement_trust (id,config_digest,topology_digest) VALUES (1,?,?) ON CONFLICT(id) DO UPDATE SET config_digest=excluded.config_digest, topology_digest=excluded.topology_digest WHERE dcr_software_statement_trust.config_digest=? AND dcr_software_statement_trust.topology_digest=?`, Args: []any{configDigest, topologyDigest, configDigest, topologyDigest}})
	if err != nil {
		return err
	}
	return checkDCRSoftwareStatementTrustWithDigest(ctx, db, configDigest, topologyDigest)
}

func ensureDCRSoftwareStatementTrustForNormalized(ctx context.Context, db Database, configDigest string, normalized MembershipSnapshot) error {
	topologyDigest := canonicalTopologyDigest(normalized.MemberIDs)
	if !normalized.Managed {
		return ensureEmbeddedDCRSoftwareStatementTrust(ctx, db, configDigest, topologyDigest)
	}
	gotConfig, gotTopology, found, err := loadDCRSoftwareStatementTrust(ctx, db)
	if err != nil {
		return err
	}
	if !found {
		status, statusErr := LoadMasterKeyRetirementBarrierStatus(ctx, db)
		if statusErr != nil {
			return statusErr
		}
		if status.Active() && status.MembershipDigest != topologyDigest {
			return fmt.Errorf("%w: active master-key retirement epoch %d (%s) blocks DCR trust initialization", ErrMasterKeyRetirementConflict, status.Epoch, status.State)
		}
		requestID, err := randomTrustRequestID("init")
		if err != nil {
			return err
		}
		_, err = Execute(ctx, db, rhiza.ExecuteRequest{
			RequestID: requestID,
			SQL: `INSERT INTO dcr_software_statement_trust (id,config_digest,topology_digest)
SELECT 1, ?, ?
WHERE NOT EXISTS (SELECT 1 FROM dcr_software_statement_trust WHERE id=1)
  AND NOT EXISTS (
      SELECT 1 FROM master_key_retirement_barrier
      WHERE barrier_id=1 AND state IN ('prepared','fenced') AND membership_digest<>?
  )`,
			Args: []any{configDigest, topologyDigest, topologyDigest},
		})
		if err != nil {
			return err
		}
		afterConfig, afterTopology, foundAfter, err := loadDCRSoftwareStatementTrust(ctx, db)
		if err != nil {
			return err
		}
		if !foundAfter {
			status, statusErr := LoadMasterKeyRetirementBarrierStatus(ctx, db)
			if statusErr == nil && status.Active() && status.MembershipDigest != topologyDigest {
				return fmt.Errorf("%w: active master-key retirement epoch %d (%s) blocked DCR trust initialization", ErrMasterKeyRetirementConflict, status.Epoch, status.State)
			}
			return ErrDCRSoftwareStatementTrustMismatch
		}
		if afterConfig != configDigest || afterTopology != topologyDigest {
			return ErrDCRSoftwareStatementTrustMismatch
		}
		return nil
	}
	if gotConfig != configDigest {
		return ErrDCRSoftwareStatementTrustMismatch
	}
	one := int64(1)
	if gotTopology == topologyDigest {
		requestID, err := randomTrustRequestID("steady")
		if err != nil {
			return err
		}
		resp, err := Execute(ctx, db, rhiza.ExecuteRequest{
			RequestID: requestID,
			Statements: []rhiza.SQLStatement{{
				SQL:                  `UPDATE dcr_software_statement_trust SET topology_digest=topology_digest WHERE id=1 AND config_digest=? AND topology_digest=?`,
				Args:                 []any{configDigest, topologyDigest},
				ExpectedRowsAffected: &one,
			}},
		})
		if err != nil {
			if errors.Is(err, rhiza.ErrCommitUnknown) {
				return err
			}
			afterConfig, afterTopology, foundAfter, readErr := loadDCRSoftwareStatementTrust(ctx, db)
			if readErr == nil && (!foundAfter || afterConfig != configDigest || afterTopology != topologyDigest) {
				return ErrDCRSoftwareStatementTrustMismatch
			}
			return err
		}
		if resp.RowsAffected != 1 {
			return ErrDCRSoftwareStatementTrustMismatch
		}
		return checkDCRSoftwareStatementTrustWithDigest(ctx, db, configDigest, topologyDigest)
	}

	status, err := LoadMasterKeyRetirementBarrierStatus(ctx, db)
	if err != nil {
		return err
	}
	if status.Active() {
		return fmt.Errorf("%w: active master-key retirement epoch %d (%s) blocks DCR topology transition", ErrMasterKeyRetirementConflict, status.Epoch, status.State)
	}
	requestID, err := randomTrustRequestID("cas")
	if err != nil {
		return err
	}
	resp, err := Execute(ctx, db, rhiza.ExecuteRequest{
		RequestID: requestID,
		Statements: []rhiza.SQLStatement{{
			SQL:                  `UPDATE dcr_software_statement_trust SET topology_digest=? WHERE id=1 AND config_digest=? AND topology_digest=? AND ` + noActiveMasterKeyRetirementSQLPredicate,
			Args:                 []any{topologyDigest, configDigest, gotTopology},
			ExpectedRowsAffected: &one,
		}},
	})
	if err != nil {
		if errors.Is(err, rhiza.ErrCommitUnknown) {
			return err
		}
		afterConfig, afterTopology, foundAfter, readErr := loadDCRSoftwareStatementTrust(ctx, db)
		if readErr == nil {
			if !foundAfter || afterConfig != configDigest {
				return ErrDCRSoftwareStatementTrustMismatch
			}
			if afterTopology == topologyDigest {
				return nil
			}
		}
		status, statusErr := LoadMasterKeyRetirementBarrierStatus(ctx, db)
		if statusErr == nil && status.Active() {
			return fmt.Errorf("%w: active master-key retirement epoch %d (%s) blocked DCR topology transition", ErrMasterKeyRetirementConflict, status.Epoch, status.State)
		}
		return err
	}
	if resp.RowsAffected != 1 {
		afterConfig, afterTopology, foundAfter, readErr := loadDCRSoftwareStatementTrust(ctx, db)
		if readErr == nil {
			if !foundAfter || afterConfig != configDigest {
				return ErrDCRSoftwareStatementTrustMismatch
			}
			if afterTopology == topologyDigest {
				return nil
			}
		}
		status, statusErr := LoadMasterKeyRetirementBarrierStatus(ctx, db)
		if statusErr == nil && status.Active() {
			return fmt.Errorf("%w: active master-key retirement epoch %d (%s) blocked DCR topology transition", ErrMasterKeyRetirementConflict, status.Epoch, status.State)
		}
		return ErrDCRSoftwareStatementTrustMismatch
	}
	return checkDCRSoftwareStatementTrustWithDigest(ctx, db, configDigest, topologyDigest)
}

func CheckDCRSoftwareStatementTrust(ctx context.Context, db Database, configDigest string, memberIDs []string) error {
	if IsNilDatabase(db) {
		return errors.New("DCR software-statement database is required")
	}
	topologyDigest, err := DCRTopologyDigest(memberIDs)
	if err != nil {
		return err
	}
	if !validDCRDigest(configDigest) {
		return errors.New("invalid DCR software-statement trust digest")
	}
	return checkDCRSoftwareStatementTrustWithDigest(ctx, db, configDigest, topologyDigest)
}

// CheckDCRSoftwareStatementTrustForMembership verifies the replicated DCR
// trust row against configDigest and the current steady-state membership
// resolved from provider.
func CheckDCRSoftwareStatementTrustForMembership(ctx context.Context, db Database, configDigest string, provider MembershipProvider) error {
	if IsNilDatabase(db) {
		return errors.New("DCR software-statement database is required")
	}
	if !validDCRDigest(configDigest) {
		return errors.New("invalid DCR software-statement trust digest")
	}
	snapshot, err := ResolveMembership(ctx, provider)
	if err != nil {
		return err
	}
	return checkDCRSoftwareStatementTrustWithDigest(ctx, db, configDigest, canonicalTopologyDigest(snapshot.MemberIDs))
}

// CheckDCRSoftwareStatementTrustForSnapshot verifies the replicated DCR trust
// row against configDigest and snapshot after validating steady-state
// membership invariants.
func CheckDCRSoftwareStatementTrustForSnapshot(ctx context.Context, db Database, configDigest string, snapshot MembershipSnapshot) error {
	if IsNilDatabase(db) {
		return errors.New("DCR software-statement database is required")
	}
	if ctx == nil {
		return errors.New("DCR software-statement context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validDCRDigest(configDigest) {
		return errors.New("invalid DCR software-statement trust digest")
	}
	normalized, err := snapshot.Normalize()
	if err != nil {
		return err
	}
	return checkDCRSoftwareStatementTrustWithDigest(ctx, db, configDigest, canonicalTopologyDigest(normalized.MemberIDs))
}

func checkDCRSoftwareStatementTrustWithDigest(ctx context.Context, db Database, configDigest, topologyDigest string) error {
	gotConfig, gotTopology, found, err := loadDCRSoftwareStatementTrust(ctx, db)
	if err != nil {
		return err
	}
	if !found || gotConfig != configDigest || gotTopology != topologyDigest {
		return ErrDCRSoftwareStatementTrustMismatch
	}
	return nil
}

func loadDCRSoftwareStatementTrust(ctx context.Context, db Database) (string, string, bool, error) {
	result, err := db.Query(ctx, rhiza.QueryRequest{SQL: `SELECT config_digest, topology_digest FROM dcr_software_statement_trust WHERE id=1`, Consistency: rhiza.ConsistencyLinearizable})
	if err != nil {
		return "", "", false, err
	}
	if len(result.Rows) == 0 {
		return "", "", false, nil
	}
	if len(result.Rows) != 1 || len(result.Rows[0]) != 2 {
		return "", "", true, ErrDCRSoftwareStatementTrustMismatch
	}
	gotConfig, configOK := result.Rows[0][0].(string)
	gotTopology, topologyOK := result.Rows[0][1].(string)
	if !configOK || !topologyOK {
		return "", "", true, ErrDCRSoftwareStatementTrustMismatch
	}
	return gotConfig, gotTopology, true, nil
}

func DCRTopologyDigest(memberIDs []string) (string, error) {
	if len(memberIDs) != 1 && len(memberIDs) != 3 {
		return "", errors.New("DCR topology must contain exactly one or three members")
	}
	members := append([]string(nil), memberIDs...)
	seen := make(map[string]struct{}, len(members))
	for _, member := range members {
		if !validRetirementID(member) {
			return "", errors.New("invalid DCR topology member")
		}
		if _, exists := seen[member]; exists {
			return "", errors.New("duplicate DCR topology member")
		}
		seen[member] = struct{}{}
	}
	sort.Strings(members)
	return canonicalTopologyDigest(members), nil
}

// ManagedDCRTopologyDigest validates 3..64 distinct valid member IDs and
// returns their canonical 43-character base64url SHA-256 topology digest.
func ManagedDCRTopologyDigest(memberIDs []string) (string, error) {
	if len(memberIDs) < minManagedMembershipMembers || len(memberIDs) > maxManagedMembershipMembers {
		return "", fmt.Errorf("managed DCR topology must contain %d to %d members", minManagedMembershipMembers, maxManagedMembershipMembers)
	}
	members, err := normalizeDistinctMemberIDs(memberIDs)
	if err != nil {
		return "", err
	}
	return canonicalTopologyDigest(members), nil
}

func randomTrustRequestID(phase string) (string, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate DCR software-statement trust request ID: %w", err)
	}
	return "dcr-software-statement-trust/" + phase + "/" + base64.RawURLEncoding.EncodeToString(nonce), nil
}

func validDCRDigest(value string) bool {
	return len(value) == 43 && strings.Trim(value, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") == ""
}
