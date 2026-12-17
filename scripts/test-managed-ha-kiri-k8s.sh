#!/bin/sh
# Run all managed HA scenarios through the same operator installation.
set -eu
export GOAUTHY_E2E_KIRI_CONTEXT=${KIRI_KUBE_CONTEXT:-kiri}
export GOAUTHY_E2E_DOCKER_CONTEXT=${KIRI_DOCKER_CONTEXT:-kiri}
export GOAUTHY_E2E_KIRI_CONTAINER=${KIRI_CONTAINER_NAME:-kiri-k8s}
export GOAUTHY_E2E_NAMESPACE=${GOAUTHY_M4_NAMESPACE:-}
export GOAUTHY_E2E_IMAGE=${GOAUTHY_M4_IMAGE:-}
exec "$(dirname "$0")/e2e-managedha-suite.sh" --kiri-k8s
