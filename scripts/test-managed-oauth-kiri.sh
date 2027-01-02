#!/bin/sh
# Build a disposable fixture from this checkout. The regular binary and
# published images never include the synthetic provider or client.
set -eu
cd "$(dirname "$0")/.."
export GOAUTHY_E2E_KIRI_CONTEXT=kiri GOAUTHY_E2E_KUBE_CONTEXT=kiri GOAUTHY_E2E_DOCKER_CONTEXT=kiri DOCKER_CONTEXT=kiri
export GOAUTHY_E2E_KIRI_CONTAINER=kiri-k8s GOAUTHY_E2E_WORKLOAD=1
unset GOAUTHY_E2E_NAMESPACE GOAUTHY_E2E_IMAGE
kiri_images() {
  docker --context kiri exec kiri-k8s ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images "$@"
}
kubectl --context kiri get nodes >/dev/null
scripts/e2e-preflight.sh kiri-inotify
base=$(mktemp -d)
tag="docker.io/library/goauthy-workload-$(date +%s)-$$:local"
digest_ref=""
cleanup() {
  rm -rf "$base"
  if [ -n "$digest_ref" ]; then kiri_images rm "$digest_ref" >/dev/null; fi
  kiri_images rm "$tag" >/dev/null 2>&1 || true
  docker --context kiri image rm "$tag" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cp -R go.mod go.sum cmd internal Dockerfile "$base"
cp e2e/managedha/testdata/workload/fixture.go "$base/internal/saas/kiri_fixture.go"
(
  cd "$base"
  python3 - <<'PY'
from pathlib import Path

def inject(path, anchor, extra):
    file = Path(path)
    text = file.read_text()
    if text.count(anchor) != 1:
        raise ValueError(f"fixture anchor changed in {file}")
    file.write_text(text.replace(anchor, anchor + "\n" + extra))

inject("cmd/goauthy/main.go", "providerStore.OnPolicyChange = saasCredentials.InvalidateProviderConnections",
       'if err:=saas.KiriWorkloadFixture(ctx,providerStore,saasCredentials,managedClients);err!=nil{return fmt.Errorf("kiri fixture: %w",err)}')
inject("internal/clients/store.go", "func sealSecret(s *Store, c *Client) error {\n\tplain := randomID()",
       'if c.ID=="fixture-worker" {plain="local-fixture-only-never-deploy"}')
PY
  docker --context kiri buildx build --build-arg GOAUTHY_BUILD_TAGS=s3 --load --tag "$tag" .
)
docker --context kiri save "$tag" | docker --context kiri exec -i kiri-k8s ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images import - >/dev/null
digest=$(kiri_images ls "name==$tag" | awk -v name="$tag" '$1==name {print $3}')
test -n "$digest"
digest_ref="${tag%:*}@$digest"
kiri_images tag "$tag" "$digest_ref"
kiri_images label "$digest_ref" io.cri-containerd.image=managed
export GOAUTHY_E2E_GUARD_IMAGE="$digest_ref"
operator="${GOAUTHY_E2E_OPERATOR_REPO_TAG:-ghcr.io/mrchypark/rhiza-operator:v0.1.13}"
opdigest=$(kiri_images ls "name==$operator" | awk -v name="$operator" '$1==name {print $3}')
if [ -z "$opdigest" ]; then
  kiri_images pull "$operator"
  opdigest=$(kiri_images ls "name==$operator" | awk -v name="$operator" '$1==name {print $3}')
fi
test -n "$opdigest"
export GOAUTHY_E2E_OPERATOR_IMAGE="$operator@$opdigest"
if kubectl --context kiri get crd rhizaclusters.rhiza.mrchypark.dev >/dev/null 2>&1; then
  export GOAUTHY_E2E_USE_EXISTING_CRDS=1
fi
go test -tags=e2e -count=1 -v -timeout 16m ./e2e/managedha -run '^TestKiriManagedOAuthWorkload$'
