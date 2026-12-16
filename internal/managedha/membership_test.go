package managedha

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza/pkg/managedsql"
	"github.com/mrchypark/rhiza/pkg/node"
	"github.com/mrchypark/rhiza/pkg/operator"
	"github.com/mrchypark/rhiza/pkg/quepaxa"
)

func TestRuntimeMembershipBoundaryFailures(t *testing.T) {
	t.Parallel()

	var nilRT *Runtime
	if got := nilRT.LocalNodeID(); got != "" {
		t.Fatalf("nil LocalNodeID=%q, want empty", got)
	}
	if _, err := nilRT.CurrentMembership(context.Background()); !errors.Is(err, storage.ErrMembershipProviderUnavailable) {
		t.Fatalf("nil CurrentMembership err=%v, want ErrMembershipProviderUnavailable", err)
	}

	unconfigured := &Runtime{}
	if got := unconfigured.LocalNodeID(); got != "" {
		t.Fatalf("unconfigured LocalNodeID=%q, want empty", got)
	}
	if _, err := unconfigured.CurrentMembership(context.Background()); !errors.Is(err, storage.ErrMembershipProviderUnavailable) {
		t.Fatalf("unconfigured CurrentMembership err=%v, want ErrMembershipProviderUnavailable", err)
	}

	var cfg managedsql.Config
	cfg.Runtime.NodeID = "rhiza-n-local"
	closedRT := &Runtime{Host: &managedsql.Host{}, cfg: cfg, hasConfig: true}
	closedRT.closed.Store(true)
	if got := closedRT.LocalNodeID(); got != "rhiza-n-local" {
		t.Fatalf("LocalNodeID=%q, want rhiza-n-local", got)
	}
	if _, err := closedRT.CurrentMembership(context.Background()); !errors.Is(err, storage.ErrMembershipProviderUnavailable) {
		t.Fatalf("closed CurrentMembership err=%v, want ErrMembershipProviderUnavailable", err)
	}

	if _, err := closedRT.CurrentMembership(nil); err == nil {
		t.Fatal("expected nil context rejection")
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := closedRT.CurrentMembership(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled CurrentMembership err=%v, want context.Canceled", err)
	}
}

func TestPreRepairMemberIDsFromPlan(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		plan    operator.V1Alpha2RepairPlan
		want    []string
		wantErr bool
	}{
		{
			name: "AddThenRemove",
			plan: operator.V1Alpha2RepairPlan{
				Sequence:      operator.V1Alpha2RepairAddThenRemove,
				OldNodeID:     "n0",
				Replacement:   operator.V1Alpha2RepairMember{NodeID: "n0b"},
				FinalVoterIDs: []quepaxa.NodeID{"n0b", "n1", "n2"},
			},
			want: []string{"n0", "n1", "n2"},
		},
		{
			name: "RemoveThenAdd",
			plan: operator.V1Alpha2RepairPlan{
				Sequence:      operator.V1Alpha2RepairRemoveThenAdd,
				OldNodeID:     "n0",
				Replacement:   operator.V1Alpha2RepairMember{NodeID: "n0b"},
				FinalVoterIDs: []quepaxa.NodeID{"n0b", "n1", "n2"},
			},
			want: []string{"n0", "n1", "n2"},
		},
		{
			name: "EmptySequenceLegacy",
			plan: operator.V1Alpha2RepairPlan{
				Sequence:      "",
				OldNodeID:     "n0",
				Replacement:   operator.V1Alpha2RepairMember{NodeID: "n0b"},
				FinalVoterIDs: []quepaxa.NodeID{"n0b", "n1", "n2"},
			},
			want: []string{"n0", "n1", "n2"},
		},
		{
			name: "Add",
			plan: operator.V1Alpha2RepairPlan{
				Sequence:      operator.V1Alpha2RepairAdd,
				OldNodeID:     "n0",
				Replacement:   operator.V1Alpha2RepairMember{NodeID: "n3"},
				FinalVoterIDs: []quepaxa.NodeID{"n0", "n1", "n2", "n3"},
			},
			want: []string{"n0", "n1", "n2"},
		},
		{
			name: "Leave",
			plan: operator.V1Alpha2RepairPlan{
				Sequence:      operator.V1Alpha2RepairLeave,
				OldNodeID:     "n3",
				FinalVoterIDs: []quepaxa.NodeID{"n0", "n1", "n2"},
			},
			want: []string{"n0", "n1", "n2", "n3"},
		},
		{
			name:    "EmptyFinalVoterIDs",
			plan:    operator.V1Alpha2RepairPlan{Sequence: operator.V1Alpha2RepairAddThenRemove, OldNodeID: "n0"},
			wantErr: true,
		},
		{
			name: "MissingReplacementInFinal",
			plan: operator.V1Alpha2RepairPlan{
				Sequence:      operator.V1Alpha2RepairAddThenRemove,
				OldNodeID:     "n0",
				Replacement:   operator.V1Alpha2RepairMember{NodeID: "n0b"},
				FinalVoterIDs: []quepaxa.NodeID{"n1", "n2", "n3"},
			},
			wantErr: true,
		},
		{
			name: "OldNodeStillInFinalForLeave",
			plan: operator.V1Alpha2RepairPlan{
				Sequence:      operator.V1Alpha2RepairLeave,
				OldNodeID:     "n3",
				FinalVoterIDs: []quepaxa.NodeID{"n0", "n1", "n2", "n3"},
			},
			wantErr: true,
		},
		{
			name: "UnsupportedSequence",
			plan: operator.V1Alpha2RepairPlan{
				Sequence:      operator.V1Alpha2RepairSequence("unknown"),
				OldNodeID:     "n0",
				Replacement:   operator.V1Alpha2RepairMember{NodeID: "n0b"},
				FinalVoterIDs: []quepaxa.NodeID{"n0b", "n1", "n2"},
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := preRepairMemberIDsFromPlan(tc.plan)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got=%v want=%v", got, tc.want)
			}
		})
	}
}

func TestResolveManagedMemberIDsClosedStates(t *testing.T) {
	t.Parallel()

	// Closed addThenRemove with AddCompletion (4-member intermediate state).
	fourMembers := []quepaxa.NodeID{"n0", "n0b", "n1", "n2"}
	closedWithAddCompletion := operator.V1Alpha2RepairRecord{
		State: "Closed",
		Plan: operator.V1Alpha2RepairPlan{
			Sequence:      operator.V1Alpha2RepairAddThenRemove,
			OldNodeID:     "n0",
			Replacement:   operator.V1Alpha2RepairMember{NodeID: "n0b"},
			FinalVoterIDs: []quepaxa.NodeID{"n0b", "n1", "n2"},
		},
		AddCompletion: &operator.V1Alpha2RepairCompletion{
			Kind:          "Terminal",
			ConfigID:      2,
			FinalVoterIDs: fourMembers,
		},
	}
	got, cfgID, err := resolveManagedMemberIDs(operator.V1Alpha2AdmissionSnapshot{}, operator.V1Alpha2StatusSnapshot{}, false, closedWithAddCompletion, true)
	if err != nil || cfgID != 2 || !reflect.DeepEqual(got, []string{"n0", "n0b", "n1", "n2"}) {
		t.Fatalf("AddCompletion got=%v cfgID=%d err=%v", got, cfgID, err)
	}

	// Closed with PreparedHandoff.Survivors (leave / removeThenAdd).
	closedWithSurvivors := operator.V1Alpha2RepairRecord{
		State: "Closed",
		Plan: operator.V1Alpha2RepairPlan{
			Sequence:      operator.V1Alpha2RepairLeave,
			OldNodeID:     "n3",
			FinalVoterIDs: []quepaxa.NodeID{"n0", "n1", "n2"},
		},
		PreparedHandoff: &operator.V1Alpha2RepairHandoff{
			Survivors: quepaxa.Cluster{
				ConfigID: 4,
				Members: []quepaxa.Member{
					{ID: "n0"},
					{ID: "n1"},
					{ID: "n2"},
				},
			},
		},
	}
	got, cfgID, err = resolveManagedMemberIDs(operator.V1Alpha2AdmissionSnapshot{}, operator.V1Alpha2StatusSnapshot{}, false, closedWithSurvivors, true)
	if err != nil || cfgID != 4 || !reflect.DeepEqual(got, []string{"n0", "n1", "n2"}) {
		t.Fatalf("Survivors got=%v cfgID=%d err=%v", got, cfgID, err)
	}
}

func TestResolveManagedMemberIDsAbortedStates(t *testing.T) {
	t.Parallel()

	for _, seq := range []operator.V1Alpha2RepairSequence{operator.V1Alpha2RepairRemoveThenAdd, ""} {
		rec := operator.V1Alpha2RepairRecord{
			State: "Aborted",
			Plan: operator.V1Alpha2RepairPlan{
				Sequence:         seq,
				ExpectedConfigID: 1,
				OldNodeID:        "n3",
				Replacement:      operator.V1Alpha2RepairMember{NodeID: "n3b"},
				FinalVoterIDs:    []quepaxa.NodeID{"n0", "n1", "n2", "n3b"},
			},
			PreparedHandoff: &operator.V1Alpha2RepairHandoff{
				Survivors: quepaxa.Cluster{
					ConfigID: 2,
					Members: []quepaxa.Member{
						{ID: "n0"},
						{ID: "n1"},
						{ID: "n2"},
					},
				},
			},
		}
		got, cfgID, err := resolveManagedMemberIDs(operator.V1Alpha2AdmissionSnapshot{}, operator.V1Alpha2StatusSnapshot{}, false, rec, true)
		if err != nil || cfgID != 2 || !reflect.DeepEqual(got, []string{"n0", "n1", "n2"}) {
			t.Fatalf("seq=%q Aborted Survivors got=%v cfgID=%d err=%v", seq, got, cfgID, err)
		}
	}

	// Empty PreparedConfig.Members must not be returned; fall through to Survivors or pre-repair plan.
	emptyPrepared := operator.V1Alpha2RepairRecord{
		State: "Aborted",
		Plan: operator.V1Alpha2RepairPlan{
			Sequence:         operator.V1Alpha2RepairAddThenRemove,
			ExpectedConfigID: 3,
			OldNodeID:        "n0",
			Replacement:      operator.V1Alpha2RepairMember{NodeID: "n0b"},
			FinalVoterIDs:    []quepaxa.NodeID{"n0b", "n1", "n2"},
		},
		PreparedHandoff: &operator.V1Alpha2RepairHandoff{
			PreparedConfig: &quepaxa.Cluster{ConfigID: 3},
		},
	}
	got, cfgID, err := resolveManagedMemberIDs(operator.V1Alpha2AdmissionSnapshot{}, operator.V1Alpha2StatusSnapshot{}, false, emptyPrepared, true)
	if err != nil || cfgID != 3 || !reflect.DeepEqual(got, []string{"n0", "n1", "n2"}) {
		t.Fatalf("empty PreparedConfig fallback got=%v cfgID=%d err=%v", got, cfgID, err)
	}
}

func TestCurrentMembershipAbortedRemoveThenAddSurvivors(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	const protocol = "rhiza-managed-request-append-only/v1"

	testNodeID := func(podUID string) quepaxa.NodeID {
		h := sha256.Sum256([]byte("rhiza-managed-node-v1\x00" + podUID))
		return quepaxa.NodeID(fmt.Sprintf("rhiza-n-%x", h))
	}

	for _, tc := range []struct {
		name          string
		initialVoters int
		seq           operator.V1Alpha2RepairSequence
		wantErr       error
	}{
		{
			name:          "4_to_3_removeThenAdd",
			initialVoters: 4,
			seq:           operator.V1Alpha2RepairRemoveThenAdd,
		},
		{
			name:          "4_to_3_empty_sequence",
			initialVoters: 4,
			seq:           "",
		},
		{
			name:          "3_to_2_removeThenAdd_fails_closed",
			initialVoters: 3,
			seq:           operator.V1Alpha2RepairRemoveThenAdd,
			wantErr:       storage.ErrManagedMembershipInvalid,
		},
		{
			name:          "3_to_2_empty_sequence_fails_closed",
			initialVoters: 3,
			seq:           "",
			wantErr:       storage.ErrManagedMembershipInvalid,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			kube, store, ref := newReplacementKubeMock(t, protocol, tc.initialVoters)

			clusterHash := sha256.Sum256([]byte("rhiza-managed-cluster-v1\x00" + ref.UID + "\x000"))
			clusterIDStr := fmt.Sprintf("rhiza-c-%x", clusterHash)
			var rtCfg managedsql.RuntimeConfig
			setHostFixtureString(&rtCfg.ClusterID, clusterIDStr)
			clusterID := rtCfg.ClusterID

			ns, err := node.ManagedNamespaceFor("", ref.UID, 0, "assignment", string(clusterID))
			if err != nil {
				t.Fatal(err)
			}

			members := make([]quepaxa.Member, tc.initialVoters)
			bootMembers := make([]operator.V1Alpha2BootstrapMember, tc.initialVoters)
			for i := range members {
				podUID := fmt.Sprintf("pod-%d", i)
				id := testNodeID(podUID)
				members[i] = quepaxa.Member{
					ID:        id,
					PeerURL:   fmt.Sprintf("quic://127.0.0.1:%d", 19100+i),
					PublicKey: quepaxa.PublicKey{byte(i + 1)},
				}
				bootMembers[i] = operator.V1Alpha2BootstrapMember{
					PodUID: podUID,
					Member: members[i],
				}
			}

			rtCfg.NodeID = members[0].ID
			rtCfg.ObjStorePrefix = ns.ConfigPrefix
			rtCfg.DataDir = t.TempDir()
			rtCfg.Members = members
			rtCfg.EnableReconfiguration = true

			n := node.New(&rtCfg)
			source, _, err := n.PreparedStartupBindingDigestsForProtocol(protocol)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := n.ManagedBootstrapPlanDigestForProtocol(source, protocol, protocol)
			if err != nil {
				t.Fatal(err)
			}
			initPlan, err := operator.NewV1Alpha2ApplicationInitPlan(ref, "logical", "deployment", "assignment", source, digest, protocol)
			if err != nil {
				t.Fatal(err)
			}
			initPlan.ApplicationProtocol = protocol

			bootstrap := operator.V1Alpha2BootstrapPlan{
				ClusterID:       clusterID,
				PhysicalBinding: source,
				EvidenceFormat:  protocol,
				Durability:      "before-ack",
				Reconfiguration: true,
				Members:         bootMembers,
			}
			depName, _ := operator.V1Alpha2GenesisDeploymentName(ref.UID)
			if _, err := operator.InitializeV1Alpha2AuthorityWithBootstrap(ctx, store, ref, depName, initPlan, bootstrap); err != nil {
				t.Fatal(err)
			}
			appInit, err := operator.LoadV1Alpha2ApplicationInit(ctx, store, ref)
			if err != nil {
				t.Fatal(err)
			}
			if _, obs, err := operator.CommitV1Alpha2ApplicationInit(ctx, store, appInit, initPlan, []byte("{}")); err != nil || obs != operator.V1Alpha2CASApplied {
				t.Fatalf("CommitV1Alpha2ApplicationInit obs=%s err=%v", obs, err)
			}

			oldMember := members[tc.initialVoters-1]
			survivors := members[:tc.initialVoters-1]
			repPodUID := "pod-rep"
			repID := testNodeID(repPodUID)

			finalIDs := make([]quepaxa.NodeID, 0, len(survivors)+1)
			wantSurvivors := make([]string, 0, len(survivors))
			for _, m := range survivors {
				finalIDs = append(finalIDs, m.ID)
				wantSurvivors = append(wantSurvivors, string(m.ID))
			}
			finalIDs = append(finalIDs, repID)
			slices.Sort(finalIDs)
			slices.Sort(wantSurvivors)

			repairPlan := operator.V1Alpha2RepairPlan{
				Sequence:          tc.seq,
				OperationID:       "op-aborted-rta",
				ClusterUID:        ref.UID,
				Generation:        0,
				DeploymentUID:     "deployment",
				StorageID:         "assignment",
				ExpectedConfigID:  1,
				ExpectedAbortSlot: 0,
				OldNodeID:         oldMember.ID,
				OldWALIdentity:    strings.Repeat("a", 64),
				Replacement: operator.V1Alpha2RepairMember{
					PodName:   "goauthy-rep",
					PodUID:    repPodUID,
					NodeID:    repID,
					PeerURL:   "quic://127.0.0.1:19999",
					PublicKey: quepaxa.PublicKey{0x42},
				},
				FinalVoterIDs:       finalIDs,
				BootstrapPlanDigest: digest,
			}
			head := []byte(`{"slot":4}`)
			record := operator.V1Alpha2RepairRecord{
				State: "Aborted",
				Plan:  repairPlan,
				PreparedHandoff: &operator.V1Alpha2RepairHandoff{
					PlanDigest:         repairPlan.Digest(),
					SourceRoot:         "",
					SourcePrefix:       ns.FinalPrefix,
					PhysicalBinding:    source,
					Head:               head,
					HeadHash:           fmt.Sprintf("%x", sha256.Sum256(head)),
					RemoveTerminalSlot: 5,
					RemoveTerminalHash: strings.Repeat("b", 64),
					Survivors: quepaxa.Cluster{
						ConfigID: 2,
						Members:  survivors,
					},
				},
				Completion: &operator.V1Alpha2RepairCompletion{
					OperationID:       repairPlan.OperationID,
					PlanDigest:        repairPlan.Digest(),
					ExpectedConfigID:  repairPlan.ExpectedConfigID,
					ExpectedAbortSlot: repairPlan.ExpectedAbortSlot,
					Kind:              "Abort",
					ConfigID:          2,
					Slot:              10,
					Hash:              strings.Repeat("c", 64),
				},
			}

			rawRecord, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			kube.mu.Lock()
			var statusMap map[string]json.RawMessage
			if err := json.Unmarshal(kube.clusterObj["status"], &statusMap); err != nil {
				kube.mu.Unlock()
				t.Fatal(err)
			}
			statusMap["repair"] = rawRecord
			kube.clusterObj["status"], err = json.Marshal(statusMap)
			kube.mu.Unlock()
			if err != nil {
				t.Fatal(err)
			}

			var cfg managedsql.Config
			cfg.Store = store
			cfg.Ref = ref
			cfg.Plan = initPlan
			cfg.Runtime = rtCfg

			rt := &Runtime{Host: &managedsql.Host{}, cfg: cfg, hasConfig: true}
			snap, err := rt.CurrentMembership(ctx)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("CurrentMembership err=%v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("CurrentMembership: %v", err)
			}
			if !snap.Managed || snap.TransitionActive || !reflect.DeepEqual(snap.MemberIDs, wantSurvivors) {
				t.Fatalf("snapshot=%+v want members=%v TransitionActive=false", snap, wantSurvivors)
			}
			if !strings.HasPrefix(snap.TopologyVersion, "cfg:2/rv:") {
				t.Fatalf("TopologyVersion=%q, want prefix cfg:2/rv:", snap.TopologyVersion)
			}

			// Calling from the removed OldNodeID must fail closed.
			removedCfg := cfg
			removedCfg.Runtime.NodeID = oldMember.ID
			removedRT := &Runtime{Host: &managedsql.Host{}, cfg: removedCfg, hasConfig: true}
			if _, err := removedRT.CurrentMembership(ctx); !errors.Is(err, storage.ErrManagedMembershipInvalid) {
				t.Fatalf("removed node CurrentMembership err=%v, want ErrManagedMembershipInvalid", err)
			}
		})
	}
}

func TestTerminalReplicaStepRequiresMatchingProof(t *testing.T) {
	for _, direction := range []operator.V1Alpha2RepairSequence{operator.V1Alpha2RepairAdd, operator.V1Alpha2RepairLeave} {
		t.Run(string(direction), func(t *testing.T) {
			step := operator.V1Alpha2ReplicaStep{Generation: 2, DeploymentUID: "dep", ConfigID: 5, From: 3, To: 4}
			ids := []quepaxa.NodeID{"a", "b", "c", "d"}
			if direction == operator.V1Alpha2RepairLeave {
				step.From, step.To = 4, 3
				ids = ids[:3]
			}
			repair := operator.V1Alpha2RepairRecord{State: "Completed", Plan: operator.V1Alpha2RepairPlan{
				Generation: 2, DeploymentUID: "dep", Sequence: direction, ExpectedConfigID: 5, FinalVoterIDs: ids,
			}, Completion: &operator.V1Alpha2RepairCompletion{Kind: "Terminal", ConfigID: 6, FinalVoterIDs: slices.Clone(ids)}}
			if !terminalReplicaStep(step, repair) {
				t.Fatal("certified final roster still blocks DCR readiness")
			}
			for _, change := range []func(*operator.V1Alpha2ReplicaStep){
				func(s *operator.V1Alpha2ReplicaStep) { s.ConfigID++ },
				func(s *operator.V1Alpha2ReplicaStep) { s.Generation++ },
				func(s *operator.V1Alpha2ReplicaStep) { s.DeploymentUID = "other" },
				func(s *operator.V1Alpha2ReplicaStep) { s.From = s.To },
			} {
				stale := step
				change(&stale)
				if terminalReplicaStep(stale, repair) {
					t.Fatalf("accepted unrelated step %+v", stale)
				}
			}
			repair.Completion.FinalVoterIDs[0] = "other"
			if terminalReplicaStep(step, repair) {
				t.Fatal("accepted different voter IDs")
			}
			repair.Completion = nil
			if terminalReplicaStep(step, repair) {
				t.Fatal("accepted missing completion")
			}
		})
	}
}
