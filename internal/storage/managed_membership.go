package storage

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

const (
	// Steady-state managed HA clusters support 3..64 voters (matching Rhiza v0.27.6).
	minManagedMembershipMembers = 3
	maxManagedMembershipMembers = 64
	maxTopologyVersionLength    = 256
)

var (
	ErrMembershipProviderUnavailable     = errors.New("membership provider is unavailable")
	ErrManagedMembershipInvalid          = errors.New("managed membership is invalid")
	ErrManagedMembershipTransitionActive = errors.New("managed membership transition is active")
)

// MembershipSnapshot captures an authoritative view of local node identity and
// cluster voter membership at a point in time.
type MembershipSnapshot struct {
	Managed          bool
	LocalNodeID      string
	MemberIDs        []string
	Generation       uint64
	TopologyVersion  string
	TransitionActive bool
}

// MembershipProvider supplies the current authoritative MembershipSnapshot.
type MembershipProvider interface {
	CurrentMembership(ctx context.Context) (MembershipSnapshot, error)
}

// MembershipProviderFunc adapts a function to MembershipProvider.
type MembershipProviderFunc func(ctx context.Context) (MembershipSnapshot, error)

func (f MembershipProviderFunc) CurrentMembership(ctx context.Context) (MembershipSnapshot, error) {
	if f == nil {
		return MembershipSnapshot{}, ErrMembershipProviderUnavailable
	}
	return f(ctx)
}

// IsNilMembershipProvider detects a nil provider hidden inside an interface.
func IsNilMembershipProvider(provider MembershipProvider) bool {
	v := reflect.ValueOf(provider)
	if !v.IsValid() {
		return true
	}
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

// StaticMembershipProvider returns an embedded-mode MembershipProvider that
// yields a defensive copy of the configured static membership.
func StaticMembershipProvider(localNodeID string, memberIDs []string) MembershipProvider {
	cloned := slices.Clone(memberIDs)
	return MembershipProviderFunc(func(context.Context) (MembershipSnapshot, error) {
		return MembershipSnapshot{
			Managed:     false,
			LocalNodeID: localNodeID,
			MemberIDs:   slices.Clone(cloned),
		}, nil
	})
}

// ResolveMembership loads and validates the current steady-state membership
// from provider. It fails closed if provider is nil, context is canceled,
// TransitionActive is true, or membership validation fails.
func ResolveMembership(ctx context.Context, provider MembershipProvider) (MembershipSnapshot, error) {
	if ctx == nil {
		return MembershipSnapshot{}, errors.New("membership context is required")
	}
	if err := ctx.Err(); err != nil {
		return MembershipSnapshot{}, err
	}
	if IsNilMembershipProvider(provider) {
		return MembershipSnapshot{}, ErrMembershipProviderUnavailable
	}
	snapshot, err := provider.CurrentMembership(ctx)
	if err != nil {
		return MembershipSnapshot{}, err
	}
	return snapshot.Normalize()
}

// ValidateStructure validates the structural invariants of s without rejecting
// TransitionActive, returning a defensive copy with sorted MemberIDs and its
// canonical 43-character base64url SHA-256 topology digest.
func (s MembershipSnapshot) ValidateStructure() (MembershipSnapshot, string, error) {
	if s.Managed {
		if len(s.MemberIDs) < minManagedMembershipMembers || len(s.MemberIDs) > maxManagedMembershipMembers {
			return MembershipSnapshot{}, "", fmt.Errorf("%w: managed membership requires %d to %d members, got %d", ErrManagedMembershipInvalid, minManagedMembershipMembers, maxManagedMembershipMembers, len(s.MemberIDs))
		}
	} else {
		if len(s.MemberIDs) != 1 && len(s.MemberIDs) != masterKeyRetirementHAMemberCount {
			return MembershipSnapshot{}, "", fmt.Errorf("%w: embedded membership requires exactly 1 or 3 members, got %d", ErrManagedMembershipInvalid, len(s.MemberIDs))
		}
	}
	members, err := normalizeDistinctMemberIDs(s.MemberIDs)
	if err != nil {
		return MembershipSnapshot{}, "", fmt.Errorf("%w: %v", ErrManagedMembershipInvalid, err)
	}
	if s.Managed {
		if !validRetirementID(s.LocalNodeID) {
			return MembershipSnapshot{}, "", fmt.Errorf("%w: managed local node ID is invalid", ErrManagedMembershipInvalid)
		}
		if !slices.Contains(members, s.LocalNodeID) {
			return MembershipSnapshot{}, "", fmt.Errorf("%w: managed local node ID %q is not in current voter set", ErrManagedMembershipInvalid, s.LocalNodeID)
		}
	} else if s.LocalNodeID != "" {
		if !validRetirementID(s.LocalNodeID) {
			return MembershipSnapshot{}, "", fmt.Errorf("%w: embedded local node ID is invalid", ErrManagedMembershipInvalid)
		}
		if !slices.Contains(members, s.LocalNodeID) {
			return MembershipSnapshot{}, "", fmt.Errorf("%w: embedded local node ID %q is not in member set", ErrManagedMembershipInvalid, s.LocalNodeID)
		}
	}
	if s.TopologyVersion != "" && (len(s.TopologyVersion) > maxTopologyVersionLength || strings.TrimSpace(s.TopologyVersion) != s.TopologyVersion) {
		return MembershipSnapshot{}, "", fmt.Errorf("%w: invalid topology version", ErrManagedMembershipInvalid)
	}
	return MembershipSnapshot{
		Managed:          s.Managed,
		LocalNodeID:      s.LocalNodeID,
		MemberIDs:        members,
		Generation:       s.Generation,
		TopologyVersion:  s.TopologyVersion,
		TransitionActive: s.TransitionActive,
	}, canonicalTopologyDigest(members), nil
}

// Normalize validates s for steady-state use, failing closed when
// TransitionActive is true, and returns a defensive copy with sorted,
// deduplicated MemberIDs.
func (s MembershipSnapshot) Normalize() (MembershipSnapshot, error) {
	if s.TransitionActive {
		return MembershipSnapshot{}, ErrManagedMembershipTransitionActive
	}
	normalized, _, err := s.ValidateStructure()
	if err != nil {
		return MembershipSnapshot{}, err
	}
	return normalized, nil
}

// TopologyDigest validates s for steady-state use and computes the canonical
// 43-character base64url SHA-256 digest of its sorted member IDs.
func (s MembershipSnapshot) TopologyDigest() (string, error) {
	normalized, err := s.Normalize()
	if err != nil {
		return "", err
	}
	return canonicalTopologyDigest(normalized.MemberIDs), nil
}

func normalizeDistinctMemberIDs(memberIDs []string) ([]string, error) {
	members := slices.Clone(memberIDs)
	slices.Sort(members)
	for i, member := range members {
		if !validRetirementID(member) {
			return nil, fmt.Errorf("invalid member ID %q", member)
		}
		if i > 0 && members[i-1] == member {
			return nil, fmt.Errorf("duplicate member ID %q", member)
		}
	}
	return members, nil
}

func canonicalTopologyDigest(sortedMembers []string) string {
	digest := sha256.Sum256([]byte(strings.Join(sortedMembers, "\x00")))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}
