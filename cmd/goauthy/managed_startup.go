package main

import (
	"errors"
	"os"

	"github.com/mrchypark/rhiza/pkg/managedbootstrap"
	"github.com/mrchypark/rhiza/pkg/operator"
)

func managedBootstrapRequest(getenv func(string) string) (managedbootstrap.ConfigRequest, error) {
	if err := validateManagedExecutionIdentity(getenv); err != nil {
		return managedbootstrap.ConfigRequest{}, err
	}
	ref := operator.V1Alpha2ClusterRef{Name: getenv("RHIZA_CLUSTER_NAME"), Namespace: getenv("POD_NAMESPACE"), UID: getenv("RHIZA_CLUSTER_UID")}
	pod, uid := getenv("POD_NAME"), getenv("POD_UID")
	f, err := os.Open(operator.V1Alpha2ManagedRuntimeProfilePath)
	if err != nil {
		return managedbootstrap.ConfigRequest{}, errors.New("managed profile unavailable")
	}
	profile, readErr := operator.DecodeV1Alpha2RuntimeProfile(f)
	if err := errors.Join(readErr, f.Close()); err != nil {
		return managedbootstrap.ConfigRequest{}, errors.New("invalid managed profile")
	}
	kube, err := operator.NewInCluster(ref.Namespace)
	if err != nil {
		return managedbootstrap.ConfigRequest{}, errors.New("managed Kubernetes client unavailable")
	}
	return managedbootstrap.ConfigRequest{
		Kube: kube, Ref: ref, PodName: pod, PodUID: uid, Profile: profile,
		IdentityPath:  operator.V1Alpha2BootstrapIdentityPath,
		BootstrapPath: operator.V1Alpha2BootstrapHandoffPath,
		RepairPath:    managedbootstrap.RepairHandoffPath,
	}, nil
}
