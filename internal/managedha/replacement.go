package managedha

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/managedsql"
	"github.com/mrchypark/rhiza/pkg/operator"
	"github.com/mrchypark/rhiza/pkg/quepaxa"
)

const (
	defaultReplacementInterval       = 2 * time.Second
	defaultReplacementAttemptTimeout = 30 * time.Second
	maxReplacementJitter             = time.Second
)

// ReplacementOptions configures the background managed voter replacement and
// trust reconciliation loop.
type ReplacementOptions struct {
	PeerPort       int
	Interval       time.Duration
	AttemptTimeout time.Duration
	OnError        func(error)
	ReconcileTrust func(context.Context) error
	TrustReady     func() bool
}

// ReconcileReplacementOnce executes one pass of managed replica reconciliation,
// closed repair/leave resumption, or candidate Pod replacement.
func (r *Runtime) ReconcileReplacementOnce(ctx context.Context) error {
	if r == nil {
		return errors.New("managed runtime is not configured")
	}
	_, _, err := r.reconcileReplacement(ctx, r.peerPort)
	return err
}

// RunReplacementLoop continuously reconciles managed voter membership and, once
// steady-state membership converges (and TrustReady reports true if set),
// invokes ReconcileTrust to keep application-level trust synchronized.
func (r *Runtime) RunReplacementLoop(ctx context.Context, opts ReplacementOptions) error {
	if ctx == nil {
		return errors.New("replacement loop context is required")
	}
	if r == nil || r.Host == nil || !r.hasConfig || r.cfg.Store == nil {
		return errors.New("managed runtime is not configured")
	}
	if r.closed.Load() {
		return errors.New("managed runtime is closed")
	}
	if opts.PeerPort < 0 || opts.PeerPort > 65535 {
		return fmt.Errorf("invalid replacement peer port %d", opts.PeerPort)
	}

	peerPort := r.peerPort
	if opts.PeerPort > 0 {
		peerPort = opts.PeerPort
	}
	interval := opts.Interval
	if interval <= 0 {
		interval = defaultReplacementInterval
	}
	attemptTimeout := opts.AttemptTimeout
	if attemptTimeout <= 0 {
		attemptTimeout = defaultReplacementAttemptTimeout
	}
	jitterMax := min(maxReplacementJitter, interval/2)

	lastSyncedDigest := ""
	for {
		if ctx.Err() != nil {
			return nil
		}
		if r.closed.Load() {
			return nil
		}

		attemptCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		_, changed, err := r.reconcileReplacement(attemptCtx, peerPort)
		if err != nil {
			cancel()
			if ctx.Err() == nil && opts.OnError != nil {
				opts.OnError(err)
			}
		} else {
			if opts.ReconcileTrust != nil && (opts.TrustReady == nil || opts.TrustReady()) {
				snap, memErr := r.CurrentMembership(attemptCtx)
				if memErr == nil && !snap.TransitionActive {
					digest, digErr := snap.TopologyDigest()
					if digErr == nil && (changed || digest != lastSyncedDigest) {
						if trustErr := opts.ReconcileTrust(attemptCtx); trustErr != nil {
							if ctx.Err() == nil && opts.OnError != nil {
								opts.OnError(trustErr)
							}
						} else {
							lastSyncedDigest = digest
						}
					}
				}
			}
			cancel()
		}

		wait := interval
		if jitterMax > 0 {
			wait += rand.N(jitterMax)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

// LeaveVoter removes a non-local voter from the cluster after desired voter
// count has been explicitly reduced by one.
func (r *Runtime) LeaveVoter(ctx context.Context, nodeID string) error {
	if ctx == nil {
		return errors.New("leave context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if r == nil || r.Host == nil {
		return errors.New("managed runtime is not configured")
	}
	if r.closed.Load() {
		return errors.New("managed runtime is closed")
	}
	if nodeID == "" || strings.TrimSpace(nodeID) != nodeID {
		return fmt.Errorf("%w: voter ID required", rhiza.ErrInvalidRequest)
	}
	return r.Host.LeaveVoter(ctx, managedsql.LeaveVoterRequest{NodeID: quepaxa.NodeID(nodeID)})
}

func (r *Runtime) reconcileReplacement(ctx context.Context, peerPortOverride int) (string, bool, error) {
	if ctx == nil {
		return "validate", false, errors.New("reconcile context is required")
	}
	if err := ctx.Err(); err != nil {
		return "validate", false, err
	}
	if r == nil || r.Host == nil || !r.hasConfig || r.cfg.Store == nil {
		return "validate", false, errors.New("managed runtime is not configured")
	}
	if r.closed.Load() {
		return "validate", false, errors.New("managed runtime is closed")
	}

	stage, err := r.Host.ReconcileExternalReplicas(ctx)
	if err != nil {
		return stage, false, err
	}
	if stage != "disabled" && stage != "idle" && stage != "ordinary-repair" {
		return stage, stage == "completed", nil
	}

	admit, err := operator.LoadV1Alpha2Admission(ctx, r.cfg.Store, r.cfg.Ref)
	if err != nil {
		return "authority", false, err
	}
	if repair, ok := admit.Repair(); ok && repair.State == "Closed" {
		if repair.Plan.Sequence == operator.V1Alpha2RepairLeave {
			if repair.Plan.OldNodeID == r.cfg.Runtime.NodeID {
				return "closed-leave-self", false, nil
			}
			err := r.Host.LeaveVoter(ctx, managedsql.LeaveVoterRequest{NodeID: repair.Plan.OldNodeID})
			return "closed-leave", err == nil, err
		}
		plan, err := r.Host.PlanVoterReplacement(ctx, operator.V1Alpha2RepairPodRequest{}, nil)
		if err != nil {
			return "closed-candidate-blocked", false, err
		}
		if plan == nil {
			return "idle", false, nil
		}
		repStage := "closed-remove"
		if repair.PreparedHandoff != nil {
			repStage = "closed-learner-add"
		}
		err = r.Host.ReplaceVoter(ctx, *plan)
		return repStage, err == nil, err
	}

	peerPort, err := r.resolvePeerPort(peerPortOverride)
	if err != nil {
		return "discovery", false, err
	}
	pods, err := operator.ObserveV1Alpha2ManagedPods(ctx, r.cfg.Store, r.cfg.Ref, peerPort)
	if err != nil {
		return "discovery", false, err
	}
	present := make([]quepaxa.NodeID, 0, len(pods))
	for _, pod := range pods {
		present = append(present, pod.Member.NodeID)
	}
	for _, pod := range pods {
		if !pod.Candidate {
			continue
		}
		plan, err := r.Host.PlanVoterReplacement(ctx, pod.Member, present)
		if err != nil {
			return "plan", false, err
		}
		if plan != nil {
			err = r.Host.ReplaceVoter(ctx, *plan)
			return "replace", err == nil, err
		}
	}
	return "idle", false, nil
}

func (r *Runtime) resolvePeerPort(override int) (int, error) {
	if override > 0 {
		if override > 65535 {
			return 0, fmt.Errorf("invalid peer port %d", override)
		}
		return override, nil
	}
	_, portText, err := net.SplitHostPort(r.cfg.Runtime.PeerAddr)
	if err != nil {
		return 0, fmt.Errorf("parse managed peer addr %q: %w", r.cfg.Runtime.PeerAddr, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid managed peer port %q", portText)
	}
	return port, nil
}
