package main

import "testing"

func TestManagedBootstrapRejectsIncompleteIdentity(t *testing.T) {
	for _, missing := range []string{"RHIZA_CLUSTER_NAME", "POD_NAMESPACE", "RHIZA_CLUSTER_UID", "POD_NAME", "POD_UID"} {
		env := map[string]string{"RHIZA_CLUSTER_NAME": "cluster", "POD_NAMESPACE": "ns", "RHIZA_CLUSTER_UID": "cluster-uid", "POD_NAME": "pod", "POD_UID": "pod-uid"}
		delete(env, missing)
		if _, err := managedBootstrapRequest(func(k string) string { return env[k] }); err == nil || err.Error() != "managed execution identity required" {
			t.Fatalf("missing %s: %v", missing, err)
		}
	}
}
