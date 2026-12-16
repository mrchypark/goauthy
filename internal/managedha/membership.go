package managedha

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/mrchypark/goauthy/internal/storage"
	"github.com/mrchypark/rhiza/pkg/operator"
	"github.com/mrchypark/rhiza/pkg/quepaxa"
)

var _ storage.MembershipProvider = (*Runtime)(nil)

// LocalNodeID returns the verified managed voter node ID for this runtime.
func (r *Runtime) LocalNodeID() string {
	if r == nil || !r.hasConfig {
		return ""
	}
	return string(r.cfg.Runtime.NodeID)
}

// CurrentMembership resolves the authoritative managed voter membership from
// the RhizaCluster CR status, distinguishing steady-state configurations from
// active transitions (Closed repairs, authority transitions, or replica steps)
// and reconstructing post-completion membership after subsequent Aborted repairs.
func (r *Runtime) CurrentMembership(ctx context.Context) (storage.MembershipSnapshot, error) {
	return r.membership(ctx, false)
}

// ReadinessMembership verifies the current roster while the operator waits
// for all existing Pods to be Ready before a downscale. Never use this view
// for mutations or retirement decisions.
func (r *Runtime) ReadinessMembership(ctx context.Context) (storage.MembershipSnapshot, error) {
	return r.membership(ctx, true)
}

func (r *Runtime) membership(ctx context.Context, readiness bool) (storage.MembershipSnapshot, error) {
	if ctx == nil {
		return storage.MembershipSnapshot{}, errors.New("membership context is required")
	}
	if err := ctx.Err(); err != nil {
		return storage.MembershipSnapshot{}, err
	}
	if r == nil || r.Host == nil || !r.hasConfig || r.cfg.Store == nil || r.cfg.Runtime.NodeID == "" {
		return storage.MembershipSnapshot{}, fmt.Errorf("%w: managed runtime is not configured", storage.ErrMembershipProviderUnavailable)
	}
	if r.closed.Load() {
		return storage.MembershipSnapshot{}, fmt.Errorf("%w: managed runtime is closed", storage.ErrMembershipProviderUnavailable)
	}

	admit, status, hasStatus, err := r.loadAuthoritativeAdmission(ctx)
	if err != nil {
		return storage.MembershipSnapshot{}, err
	}

	gen := admit.Authority().Generation
	if gen < 0 {
		return storage.MembershipSnapshot{}, fmt.Errorf("%w: negative authority generation %d", storage.ErrManagedMembershipInvalid, gen)
	}

	transitionBytes := bytes.TrimSpace(admit.Transition())
	hasAuthorityTransition := len(transitionBytes) > 0 && !bytes.Equal(transitionBytes, []byte("null"))
	step, hasReplicaStep, stepErr := admit.ReplicaStep()
	if stepErr != nil {
		return storage.MembershipSnapshot{}, fmt.Errorf("%w: %v", storage.ErrMembershipProviderUnavailable, stepErr)
	}
	repair, hasRepair := admit.Repair()
	memberIDs, configID, err := resolveManagedMemberIDs(admit, status, hasStatus, repair, hasRepair)
	if err != nil {
		return storage.MembershipSnapshot{}, err
	}

	// The prior roster is valid for probes only, until the repair closes.
	checkingPrior := readiness && step.To == step.From-1 && step.ConfigID == configID && int(step.From) == len(memberIDs)
	transitionActive := admit.SQLReservationsClosed() || hasAuthorityTransition ||
		(hasReplicaStep && !checkingPrior && !terminalReplicaStep(step, repair)) ||
		(hasRepair && repair.State != "Completed" && repair.State != "Aborted")

	rv := admit.ResourceVersion()
	topologyVersion := fmt.Sprintf("cfg:%d/rv:%s", configID, rv)
	if len(topologyVersion) > 256 {
		topologyVersion = rv
	}

	snapshot := storage.MembershipSnapshot{
		Managed:          true,
		LocalNodeID:      string(r.cfg.Runtime.NodeID),
		MemberIDs:        memberIDs,
		Generation:       uint64(gen),
		TopologyVersion:  topologyVersion,
		TransitionActive: transitionActive,
	}
	validated, _, err := snapshot.ValidateStructure()
	if err != nil {
		return storage.MembershipSnapshot{}, err
	}
	return validated, nil
}

// Rhiza clears a step only after Kubernetes reports every voter Ready.
// DCR readiness can use the validated terminal roster for this exact step.
// A stale completion from a previous change must keep the fence closed.
func terminalReplicaStep(step operator.V1Alpha2ReplicaStep, repair operator.V1Alpha2RepairRecord) bool {
	p, c := repair.Plan, repair.Completion
	if repair.State != "Completed" || c == nil || c.Kind != "Terminal" ||
		p.Generation != step.Generation || p.DeploymentUID != step.DeploymentUID ||
		p.ExpectedConfigID != step.ConfigID || c.ConfigID != step.ConfigID+1 ||
		len(p.FinalVoterIDs) != int(step.To) || !slices.Equal(p.FinalVoterIDs, c.FinalVoterIDs) {
		return false
	}
	return (p.Sequence == operator.V1Alpha2RepairAdd && step.To == step.From+1) ||
		(p.Sequence == operator.V1Alpha2RepairLeave && step.To == step.From-1)
}

func (r *Runtime) loadAuthoritativeAdmission(ctx context.Context) (operator.V1Alpha2AdmissionSnapshot, operator.V1Alpha2StatusSnapshot, bool, error) {
	const maxRVAttempts = 3
	for attempt := 0; attempt < maxRVAttempts; attempt++ {
		admit, err := operator.LoadV1Alpha2Admission(ctx, r.cfg.Store, r.cfg.Ref)
		if err != nil {
			return operator.V1Alpha2AdmissionSnapshot{}, operator.V1Alpha2StatusSnapshot{}, false, fmt.Errorf("%w: %v", storage.ErrMembershipProviderUnavailable, err)
		}
		if _, hasRepair := admit.Repair(); hasRepair {
			return admit, operator.V1Alpha2StatusSnapshot{}, false, nil
		}
		status, err := r.cfg.Store.Load(ctx, r.cfg.Ref)
		if err != nil {
			return operator.V1Alpha2AdmissionSnapshot{}, operator.V1Alpha2StatusSnapshot{}, false, fmt.Errorf("%w: %v", storage.ErrMembershipProviderUnavailable, err)
		}
		if status.ResourceVersion() == admit.ResourceVersion() {
			return admit, status, true, nil
		}
	}
	return operator.V1Alpha2AdmissionSnapshot{}, operator.V1Alpha2StatusSnapshot{}, false, fmt.Errorf("%w: cluster status resourceVersion changed during genesis membership read", storage.ErrMembershipProviderUnavailable)
}

func resolveManagedMemberIDs(
	admit operator.V1Alpha2AdmissionSnapshot,
	status operator.V1Alpha2StatusSnapshot,
	hasStatus bool,
	repair operator.V1Alpha2RepairRecord,
	hasRepair bool,
) ([]string, uint64, error) {
	if !hasRepair {
		if !hasStatus {
			return nil, 0, fmt.Errorf("%w: genesis status snapshot missing", storage.ErrMembershipProviderUnavailable)
		}
		plan, err := status.BootstrapPlan()
		if err != nil {
			return nil, 0, fmt.Errorf("%w: %v", storage.ErrManagedMembershipInvalid, err)
		}
		members := make([]string, 0, len(plan.Members))
		for _, m := range plan.Members {
			members = append(members, string(m.Member.ID))
		}
		return members, 1, nil
	}

	switch repair.State {
	case "Completed":
		if repair.Completion == nil || repair.Completion.Kind != "Terminal" {
			return nil, 0, fmt.Errorf("%w: completed repair lacks terminal proof", storage.ErrManagedMembershipInvalid)
		}
		return nodeIDsToStrings(repair.Completion.FinalVoterIDs), repair.Completion.ConfigID, nil

	case "Aborted":
		if repair.PreparedHandoff != nil && repair.PreparedHandoff.PreparedConfig != nil && len(repair.PreparedHandoff.PreparedConfig.Members) > 0 {
			return clusterMemberStrings(*repair.PreparedHandoff.PreparedConfig), uint64(repair.PreparedHandoff.PreparedConfig.ConfigID), nil
		}
		if repair.PreparedHandoff != nil && len(repair.PreparedHandoff.Survivors.Members) > 0 {
			return clusterMemberStrings(repair.PreparedHandoff.Survivors), uint64(repair.PreparedHandoff.Survivors.ConfigID), nil
		}
		members, err := preRepairMemberIDsFromPlan(repair.Plan)
		if err != nil {
			return nil, 0, fmt.Errorf("%w: %v", storage.ErrManagedMembershipInvalid, err)
		}
		return members, repair.Plan.ExpectedConfigID, nil

	default:
		if repair.AddCompletion != nil && len(repair.AddCompletion.FinalVoterIDs) > 0 {
			return nodeIDsToStrings(repair.AddCompletion.FinalVoterIDs), repair.AddCompletion.ConfigID, nil
		}
		if repair.PreparedHandoff != nil && repair.PreparedHandoff.PreparedConfig != nil && len(repair.PreparedHandoff.PreparedConfig.Members) > 0 {
			return clusterMemberStrings(*repair.PreparedHandoff.PreparedConfig), uint64(repair.PreparedHandoff.PreparedConfig.ConfigID), nil
		}
		if repair.PreparedHandoff != nil && len(repair.PreparedHandoff.Survivors.Members) > 0 {
			return clusterMemberStrings(repair.PreparedHandoff.Survivors), uint64(repair.PreparedHandoff.Survivors.ConfigID), nil
		}
		members, err := preRepairMemberIDsFromPlan(repair.Plan)
		if err != nil {
			return nil, 0, fmt.Errorf("%w: %v", storage.ErrManagedMembershipInvalid, err)
		}
		return members, repair.Plan.ExpectedConfigID, nil
	}
}

func nodeIDsToStrings(ids []quepaxa.NodeID) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, string(id))
	}
	return out
}

func clusterMemberStrings(cluster quepaxa.Cluster) []string {
	out := make([]string, 0, len(cluster.Members))
	for _, m := range cluster.Members {
		out = append(out, string(m.ID))
	}
	return out
}

func preRepairMemberIDsFromPlan(plan operator.V1Alpha2RepairPlan) ([]string, error) {
	if len(plan.FinalVoterIDs) == 0 {
		return nil, errors.New("repair plan finalVoterIDs is empty")
	}
	switch plan.Sequence {
	case operator.V1Alpha2RepairAdd:
		if plan.Replacement.NodeID == "" {
			return nil, errors.New("add repair plan missing replacement node ID")
		}
		members := make([]string, 0, len(plan.FinalVoterIDs))
		foundReplacement := false
		for _, id := range plan.FinalVoterIDs {
			if id == "" {
				return nil, errors.New("repair plan contains empty voter ID")
			}
			if id == plan.Replacement.NodeID {
				foundReplacement = true
				continue
			}
			members = append(members, string(id))
		}
		if !foundReplacement {
			return nil, errors.New("add repair plan finalVoterIDs missing replacement node ID")
		}
		slices.Sort(members)
		return members, nil

	case operator.V1Alpha2RepairLeave:
		if plan.OldNodeID == "" {
			return nil, errors.New("leave repair plan missing old node ID")
		}
		members := make([]string, 0, len(plan.FinalVoterIDs)+1)
		for _, id := range plan.FinalVoterIDs {
			if id == "" {
				return nil, errors.New("repair plan contains empty voter ID")
			}
			if id == plan.OldNodeID {
				return nil, errors.New("leave repair plan finalVoterIDs still contains old node ID")
			}
			members = append(members, string(id))
		}
		members = append(members, string(plan.OldNodeID))
		slices.Sort(members)
		return members, nil

	case operator.V1Alpha2RepairAddThenRemove, operator.V1Alpha2RepairRemoveThenAdd, "":
		if plan.OldNodeID == "" || plan.Replacement.NodeID == "" || plan.OldNodeID == plan.Replacement.NodeID {
			return nil, errors.New("replacement repair plan has invalid old/replacement node IDs")
		}
		members := make([]string, 0, len(plan.FinalVoterIDs))
		foundReplacement := false
		for _, id := range plan.FinalVoterIDs {
			if id == "" {
				return nil, errors.New("repair plan contains empty voter ID")
			}
			if id == plan.OldNodeID {
				return nil, errors.New("replacement repair plan finalVoterIDs still contains old node ID")
			}
			if id == plan.Replacement.NodeID {
				foundReplacement = true
				continue
			}
			members = append(members, string(id))
		}
		if !foundReplacement {
			return nil, errors.New("replacement repair plan finalVoterIDs missing replacement node ID")
		}
		members = append(members, string(plan.OldNodeID))
		slices.Sort(members)
		return members, nil

	default:
		return nil, fmt.Errorf("unsupported repair sequence %q", plan.Sequence)
	}
}
