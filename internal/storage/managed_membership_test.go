package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
)

func testManagedNodeID(podUID string) string {
	sum := sha256.Sum256([]byte("rhiza-managed-node-v1\x00" + podUID))
	return "rhiza-n-" + hex.EncodeToString(sum[:])
}

func TestResolveMembershipFailsClosedMatrix(t *testing.T) {
	t.Parallel()
	n0 := testManagedNodeID("pod-0")
	n1 := testManagedNodeID("pod-1")
	n2 := testManagedNodeID("pod-2")
	n3 := testManagedNodeID("pod-3")

	if _, err := ResolveMembership(nil, StaticMembershipProvider(n0, []string{n0, n1, n2})); err == nil {
		t.Fatal("nil context accepted")
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ResolveMembership(canceledCtx, StaticMembershipProvider(n0, []string{n0, n1, n2})); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context err=%v", err)
	}

	var nilFunc MembershipProviderFunc
	for _, provider := range []MembershipProvider{nil, nilFunc} {
		if _, err := ResolveMembership(context.Background(), provider); !errors.Is(err, ErrMembershipProviderUnavailable) {
			t.Fatalf("nil provider err=%v", err)
		}
	}

	wantErr := errors.New("admission unavailable")
	errProvider := MembershipProviderFunc(func(context.Context) (MembershipSnapshot, error) {
		return MembershipSnapshot{}, wantErr
	})
	if _, err := ResolveMembership(context.Background(), errProvider); !errors.Is(err, wantErr) {
		t.Fatalf("provider error=%v, want %v", err, wantErr)
	}

	for _, snap := range []MembershipSnapshot{
		{Managed: true, LocalNodeID: n0, TransitionActive: true},
		{Managed: true, LocalNodeID: n0, MemberIDs: []string{n0, n1, n2}, TransitionActive: true},
		{Managed: true, LocalNodeID: n0, MemberIDs: []string{n0, n1, n2, n3}, TransitionActive: true},
	} {
		provider := MembershipProviderFunc(func(context.Context) (MembershipSnapshot, error) {
			return snap, nil
		})
		if _, err := ResolveMembership(context.Background(), provider); !errors.Is(err, ErrManagedMembershipTransitionActive) {
			t.Fatalf("transition active snap=%#v err=%v", snap, err)
		}
	}

	overLimit := make([]string, maxManagedMembershipMembers+1)
	for i := range overLimit {
		overLimit[i] = testManagedNodeID("pod-" + string(rune('a'+i/26)) + string(rune('a'+i%26)))
	}

	for _, snap := range []MembershipSnapshot{
		{Managed: true, LocalNodeID: n0, MemberIDs: nil},
		{Managed: true, LocalNodeID: n0, MemberIDs: []string{n0}},
		{Managed: true, LocalNodeID: n0, MemberIDs: []string{n0, n1}},
		{Managed: true, LocalNodeID: overLimit[0], MemberIDs: overLimit},
		{Managed: true, LocalNodeID: n0, MemberIDs: []string{n0, n0, n1}},
		{Managed: true, LocalNodeID: n0, MemberIDs: []string{n0, "bad id", n2}},
		{Managed: true, LocalNodeID: "", MemberIDs: []string{n0, n1, n2}},
		{Managed: true, LocalNodeID: n3, MemberIDs: []string{n0, n1, n2}},
		{Managed: true, LocalNodeID: n0, MemberIDs: []string{n0, n1, n2}, TopologyVersion: " v1"},
		{Managed: true, LocalNodeID: n0, MemberIDs: []string{n0, n1, n2}, TopologyVersion: strings.Repeat("v", maxTopologyVersionLength+1)},
		{Managed: false, LocalNodeID: "node-0", MemberIDs: nil},
		{Managed: false, LocalNodeID: "node-0", MemberIDs: []string{"node-0", "node-1"}},
		{Managed: false, LocalNodeID: "node-0", MemberIDs: []string{"node-0", "node-1", "node-2", "node-3"}},
		{Managed: false, LocalNodeID: "node-9", MemberIDs: []string{"node-0", "node-1", "node-2"}},
	} {
		if _, err := snap.Normalize(); !errors.Is(err, ErrManagedMembershipInvalid) {
			t.Fatalf("invalid snapshot %#v err=%v", snap, err)
		}
	}
}

func TestMembershipSnapshotValidateStructureAndNormalize(t *testing.T) {
	t.Parallel()
	n0 := testManagedNodeID("pod-0")
	n1 := testManagedNodeID("pod-1")
	n2 := testManagedNodeID("pod-2")
	n3 := testManagedNodeID("pod-3")
	n4 := testManagedNodeID("pod-4")

	input := []string{n2, n0, n1}
	structured, digest, err := (MembershipSnapshot{
		Managed:          true,
		LocalNodeID:      n1,
		MemberIDs:        input,
		Generation:       7,
		TopologyVersion:  "rv-42",
		TransitionActive: true,
	}).ValidateStructure()
	if err != nil {
		t.Fatalf("ValidateStructure: %v", err)
	}
	if !structured.TransitionActive || structured.Generation != 7 || structured.TopologyVersion != "rv-42" {
		t.Fatalf("structured=%#v", structured)
	}
	input[0] = "mutated"
	wantSorted := []string{n2, n0, n1}
	slices.Sort(wantSorted)
	if !slices.Equal(structured.MemberIDs, wantSorted) {
		t.Fatalf("sorted=%v want %v", structured.MemberIDs, wantSorted)
	}
	wantDigest, err := ManagedDCRTopologyDigest([]string{n0, n1, n2})
	if err != nil || digest != wantDigest || len(digest) != 43 {
		t.Fatalf("digest=%q want=%q err=%v", digest, wantDigest, err)
	}

	for _, members := range [][]string{{n0, n1, n2}, {n3, n1, n0, n2}, {n4, n2, n0, n3, n1}} {
		snap := MembershipSnapshot{Managed: true, LocalNodeID: n0, MemberIDs: members}
		gotDigest, err := snap.TopologyDigest()
		if err != nil || len(gotDigest) != 43 {
			t.Fatalf("members=%v digest=%q err=%v", members, gotDigest, err)
		}
	}

	staticInput := []string{"node-2", "node-0", "node-1"}
	staticProvider := StaticMembershipProvider("node-1", staticInput)
	staticInput[0] = "mutated"
	resolved, err := ResolveMembership(context.Background(), staticProvider)
	if err != nil {
		t.Fatalf("ResolveMembership(static): %v", err)
	}
	if resolved.Managed || resolved.LocalNodeID != "node-1" || !slices.Equal(resolved.MemberIDs, []string{"node-0", "node-1", "node-2"}) {
		t.Fatalf("resolved=%#v", resolved)
	}
}
