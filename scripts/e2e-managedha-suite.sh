#!/bin/sh
# Opaque-box E2E test runner for GoAuthy Managed HA.
set -eu

usage() {
	echo "usage: $0 --compile | --non-kiri | --kiri-k8s | --all" >&2
	exit 2
}

[ "$#" -eq 1 ] || usage
mode=$1
case "$mode" in
	--compile|--non-kiri|--kiri-k8s|--all) ;;
	*) usage ;;
esac

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

if [ -d "${HOME:-}/.kiri/bin" ]; then
	PATH="$HOME/.kiri/bin:$PATH"
	export PATH
fi

nonce=$(date +%s)-$$
suite_owns_image=false
if [ -z "${GOAUTHY_E2E_IMAGE:-}" ]; then
	GOAUTHY_E2E_IMAGE="goauthy:e2e-$nonce"
	suite_owns_image=true
elif [ -z "$(printf '%s' "$GOAUTHY_E2E_IMAGE" | tr -d '[:space:]')" ]; then
	echo 'GOAUTHY_E2E_IMAGE must not be whitespace-only' >&2
	exit 2
fi
suite_namespace_mode=prefix
if [ -n "${GOAUTHY_E2E_NAMESPACE:-}" ]; then
	suite_namespace_mode=exact
	export GOAUTHY_E2E_NAMESPACE
else
	: "${GOAUTHY_E2E_NAMESPACE_PREFIX:=goauthy-e2e-$nonce}"
	case "$GOAUTHY_E2E_NAMESPACE_PREFIX" in
		''|*[!a-z0-9-]*) echo 'GOAUTHY_E2E_NAMESPACE_PREFIX must be lowercase alphanumeric/hyphen' >&2; exit 2 ;;
	esac
	export GOAUTHY_E2E_NAMESPACE_PREFIX
fi
: "${GOAUTHY_E2E_PORT:=18980}"
: "${GOAUTHY_E2E_KIRI_CONTEXT:=kiri}"
: "${GOAUTHY_E2E_KIRI_CONTAINER:=kiri-k8s}"
if [ "${GOAUTHY_E2E_DOCKER_CONTEXT+set}" != "set" ]; then
	GOAUTHY_E2E_DOCKER_CONTEXT="kiri"
fi
GOAUTHY_E2E_KUBE_CONTEXT="$GOAUTHY_E2E_KIRI_CONTEXT"

export GOAUTHY_E2E_IMAGE GOAUTHY_E2E_PORT \
	GOAUTHY_E2E_KIRI_CONTEXT GOAUTHY_E2E_KUBE_CONTEXT \
	GOAUTHY_E2E_KIRI_CONTAINER GOAUTHY_E2E_DOCKER_CONTEXT

docker_kiri() {
	if [ -n "$GOAUTHY_E2E_DOCKER_CONTEXT" ]; then
		docker --context "$GOAUTHY_E2E_DOCKER_CONTEXT" "$@"
	else
		docker "$@"
	fi
}

ensure_kiri_kubeconfig() {
	if [ -z "${KUBECONFIG:-}" ] && command -v kubectl >/dev/null 2>&1; then
		if ! kubectl --context "$GOAUTHY_E2E_KIRI_CONTEXT" get nodes >/dev/null 2>&1; then
			if [ -f "${HOME:-}/.kiri/kubeconfig" ]; then
				KUBECONFIG="$HOME/.kiri/kubeconfig"
				export KUBECONFIG
			fi
		fi
	fi
}

host_data_dir_for_ns() {
	ns=$1
	run_id=${ns#goauthy-e2e-}
	[ -n "$run_id" ] || run_id=$nonce
	printf '/var/lib/goauthy-versity-data-%s\n' "$run_id"
}

validate_port() {
	case "$GOAUTHY_E2E_PORT" in ''|*[!0-9]*) echo 'GOAUTHY_E2E_PORT must be decimal' >&2; exit 2 ;; esac
	[ "$GOAUTHY_E2E_PORT" -ge 1024 ] && [ "$GOAUTHY_E2E_PORT" -le 65532 ] || { echo 'GOAUTHY_E2E_PORT out of range (1024..65532)' >&2; exit 2; }
}

work_dir=
lock_acquired=false
kiri_run_active=false

guard_tag=
guard_ref=
kiri_images() {
 docker_kiri exec "$GOAUTHY_E2E_KIRI_CONTAINER" ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images "$@"
}

prepare_guard_image() {
 if [ -z "${GOAUTHY_E2E_GUARD_IMAGE:-}" ]; then
  guard_tag="docker.io/library/goauthy-guard-$nonce:local"
  docker_kiri tag "$GOAUTHY_E2E_IMAGE" "$guard_tag"
  docker_kiri save "$guard_tag" | docker_kiri exec -i "$GOAUTHY_E2E_KIRI_CONTAINER" ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images import - >/dev/null
  hash=$(kiri_images ls "name==$guard_tag" | awk -v tag="$guard_tag" '$1 == tag {print $3}')
  guard_ref="${guard_tag%:*}@$hash"
  kiri_images tag "$guard_tag" "$guard_ref"
  kiri_images label "$guard_ref" io.cri-containerd.image=managed
  export GOAUTHY_E2E_GUARD_IMAGE="$guard_ref"
 fi
 printf '%s\n' "$GOAUTHY_E2E_GUARD_IMAGE" | grep -Eq '^[a-z0-9./:_-]+@sha256:[0-9a-f]{64}$' || return 1
}

cleanup_kiri_artifacts() {
 rc=0
 if [ -n "$guard_tag" ]; then
  if [ -n "$guard_ref" ]; then kiri_images rm "$guard_ref" || rc=1; fi
  kiri_images rm "$guard_tag" || rc=1
  docker_kiri rmi "$guard_tag" || rc=1
  guard_tag=
  guard_ref=
 fi
	if command -v kubectl >/dev/null 2>&1; then
		if [ "$suite_namespace_mode" = exact ]; then
			if kubectl --context "$GOAUTHY_E2E_KIRI_CONTEXT" get namespace "$GOAUTHY_E2E_NAMESPACE" >/dev/null 2>&1; then
				helm --kube-context "$GOAUTHY_E2E_KIRI_CONTEXT" --namespace "$GOAUTHY_E2E_NAMESPACE" uninstall rhiza --ignore-not-found --timeout 1m || rc=1
				kubectl --context "$GOAUTHY_E2E_KIRI_CONTEXT" delete namespace "$GOAUTHY_E2E_NAMESPACE" --ignore-not-found --wait=true --timeout=180s >/dev/null 2>&1 || rc=1
			fi
		else
			prefix_ns=$(kubectl --context "$GOAUTHY_E2E_KIRI_CONTEXT" get namespaces -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null | grep "^${GOAUTHY_E2E_NAMESPACE_PREFIX}-" || true)
			for ns in $prefix_ns; do
				helm --kube-context "$GOAUTHY_E2E_KIRI_CONTEXT" --namespace "$ns" uninstall rhiza --ignore-not-found --timeout 1m || rc=1
				kubectl --context "$GOAUTHY_E2E_KIRI_CONTEXT" delete namespace "$ns" --ignore-not-found --wait=true --timeout=180s >/dev/null 2>&1 || rc=1
			done
		fi

	fi
	if command -v docker >/dev/null 2>&1; then
		if [ "$(docker_kiri inspect -f '{{.State.Running}}' "$GOAUTHY_E2E_KIRI_CONTAINER" 2>/dev/null || true)" = "true" ]; then
			if [ "$suite_namespace_mode" = exact ]; then
				host_data_dir=$(host_data_dir_for_ns "$GOAUTHY_E2E_NAMESPACE")
				docker_kiri exec "$GOAUTHY_E2E_KIRI_CONTAINER" rm -rf "$host_data_dir" >/dev/null 2>&1 || rc=1
			else
				prefix_run_id=${GOAUTHY_E2E_NAMESPACE_PREFIX#goauthy-e2e-}
				if [ -n "$prefix_run_id" ] && [ "$GOAUTHY_E2E_NAMESPACE_PREFIX" != "goauthy-e2e" ]; then
					docker_kiri exec "$GOAUTHY_E2E_KIRI_CONTAINER" sh -c 'rm -rf /var/lib/goauthy-versity-data-'"$prefix_run_id"'-*' >/dev/null 2>&1 || rc=1
				fi
			fi
			if [ "$suite_owns_image" = true ]; then
				docker_kiri exec "$GOAUTHY_E2E_KIRI_CONTAINER" ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images rm "docker.io/library/$GOAUTHY_E2E_IMAGE" "docker.io/$GOAUTHY_E2E_IMAGE" "$GOAUTHY_E2E_IMAGE" >/dev/null 2>&1 || true
			fi
		fi
		if [ "$suite_owns_image" = true ]; then
			docker_kiri rmi -f "$GOAUTHY_E2E_IMAGE" >/dev/null 2>&1 || true
		fi
	fi
	return "$rc"
}

cleanup_owned_image() {
	if [ "$suite_owns_image" = true ] && command -v docker >/dev/null 2>&1; then
		docker rmi -f "$GOAUTHY_E2E_IMAGE" >/dev/null 2>&1 || true
		if [ -n "$GOAUTHY_E2E_DOCKER_CONTEXT" ]; then
			docker_kiri rmi -f "$GOAUTHY_E2E_IMAGE" >/dev/null 2>&1 || true
		fi
	fi
}

cleanup() {
	status=$?
	trap - 0 1 2 15
	if [ "$kiri_run_active" = true ]; then
		cleanup_kiri_artifacts || status=1
		kiri_run_active=false
	fi
	cleanup_owned_image
	if [ -n "$work_dir" ] && [ -e "$work_dir" ]; then
		rm -rf "$work_dir" || status=1
	fi
	if [ "$lock_acquired" = true ]; then
		e2e_port_lock_release || status=1
	fi
	exit "$status"
}

run_json_zero_skip() {
	pkg=$1
	pattern=$2
	timeout=$3
	json_out="$work_dir/test-json.jsonl"
	rm -f "$json_out"
	set +e
	if [ -n "$pattern" ]; then
		go test -json -tags=e2e,s3,gcs -mod=readonly -count=1 -v "$pkg" -run "$pattern" -timeout "$timeout" >"$json_out"
	else
		go test -json -tags=e2e,s3,gcs -mod=readonly -count=1 -v "$pkg" -timeout "$timeout" >"$json_out"
	fi
	rc=$?
	set -e
	cat "$json_out"
	if [ "$rc" -ne 0 ] || ! awk '
		/"Test":/ && /"Action":"pass"/ { pass++ }
		/"Test":/ && /"Action":"fail"/ { fail++ }
		/"Test":/ && /"Action":"skip"/ { skip++ }
		END {
			printf "summary: pass=%d fail=%d skip=%d\n", pass+0, fail+0, skip+0 > "/dev/stderr"
			exit !(pass > 0 && fail == 0 && skip == 0)
		}
	' "$json_out"; then
		echo "E2E suite failed or recorded skips (pkg=$pkg pattern=$pattern rc=$rc)" >&2
		return 1
	fi
}

run_compile() {
	echo "=== compile check: ./e2e/managedha/... ==="
	go test -tags=e2e,s3,gcs -mod=readonly -c -o /dev/null ./e2e/managedha/...
}

run_non_kiri() {
	echo "=== non-kiri E2E (Tiers 1-3) ==="
	work_dir=$(mktemp -d)
	trap cleanup 0
	trap 'exit 129' 1
	trap 'exit 130' 2
	trap 'exit 143' 15
	run_json_zero_skip ./e2e/managedha '^TestManagedHAR[1-4]|^TestManagedHAPairwise' 40m
	cleanup_owned_image
	if [ "$suite_owns_image" = true ] && command -v docker >/dev/null 2>&1; then
		leftover_non_kiri=$(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | awk -v img="$GOAUTHY_E2E_IMAGE" '$0 == img { print }' || true)
		if [ -n "$leftover_non_kiri" ]; then
			echo "leftover test images after non-kiri: $leftover_non_kiri" >&2
			exit 1
		fi
	fi
	rm -rf "$work_dir"
	[ ! -e "$work_dir" ] || { echo "temp dir cleanup failed: $work_dir" >&2; exit 1; }
	work_dir=
}

run_kiri_k8s() {
	echo "=== kiri-k8s 3-pod Managed HA E2E (Tier 4) ==="
	validate_port
	for tool in docker kiri kubectl kustomize helm go nc; do
		command -v "$tool" >/dev/null 2>&1 || { echo "missing required tool: $tool" >&2; exit 1; }
	done

	ensure_kiri_kubeconfig
	"$root/scripts/e2e-preflight.sh" host-capacity

	kiri_status=$(kiri k8s status --json 2>/dev/null || true)
	case "$kiri_status" in
		*'"state":"running"'*|*'"state": "running"'*) ;;
		*) echo "kiri k8s is not running (run 'kiri k8s start' first): $kiri_status" >&2; exit 1 ;;
	esac

	if [ "$(docker_kiri inspect -f '{{.State.Running}}' "$GOAUTHY_E2E_KIRI_CONTAINER" 2>/dev/null || true)" != "true" ]; then
		echo "kiri-k8s container $GOAUTHY_E2E_KIRI_CONTAINER is not running" >&2
		exit 1
	fi

	kubectl --context "$GOAUTHY_E2E_KIRI_CONTEXT" get node >/dev/null 2>&1 || {
		echo "kubectl --context $GOAUTHY_E2E_KIRI_CONTEXT get node failed" >&2
		exit 1
	}

	if ! "$root/scripts/e2e-preflight.sh" kiri-inotify >/dev/null 2>&1; then
		inotify=$(docker_kiri exec "$GOAUTHY_E2E_KIRI_CONTAINER" cat /proc/sys/fs/inotify/max_user_instances 2>/dev/null || echo 0)
		case "$inotify" in ''|*[!0-9]*) inotify=0 ;; esac
		[ "$inotify" -ge 256 ] || {
			echo "kiri-k8s fs.inotify.max_user_instances=$inotify (< 256)" >&2
			exit 1
		}
	fi

	if [ "$suite_namespace_mode" = exact ]; then
		if kubectl --context "$GOAUTHY_E2E_KIRI_CONTEXT" get namespace "$GOAUTHY_E2E_NAMESPACE" >/dev/null 2>&1; then
			echo "refusing to reuse pre-existing namespace: $GOAUTHY_E2E_NAMESPACE" >&2
			exit 1
		fi
	else
		existing_prefix_ns=$(kubectl --context "$GOAUTHY_E2E_KIRI_CONTEXT" get namespaces -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null | grep "^${GOAUTHY_E2E_NAMESPACE_PREFIX}-" || true)
		if [ -n "$existing_prefix_ns" ]; then
			echo "refusing to reuse pre-existing namespaces: $existing_prefix_ns" >&2
			exit 1
		fi
	fi

	. "$root/scripts/e2e-port-lock.sh"
	work_dir=$(mktemp -d)
	kiri_run_active=true
	trap cleanup 0
	trap 'exit 129' 1
	trap 'exit 130' 2
	trap 'exit 143' 15
	e2e_port_lock_acquire
	lock_acquired=true

	if [ "$suite_owns_image" = true ] || ! docker_kiri image inspect "$GOAUTHY_E2E_IMAGE" >/dev/null 2>&1; then
		echo "Building container image $GOAUTHY_E2E_IMAGE"
		docker_kiri buildx build --build-arg GOAUTHY_BUILD_TAGS=s3 --load --tag "$GOAUTHY_E2E_IMAGE" "$root"
	fi

	prepare_guard_image
	run_json_zero_skip ./e2e/managedha '^TestManagedHAKiriK8s' 30m

	cleanup_kiri_artifacts
	kiri_run_active=false

	# Verify zero leftover disposable namespace / goauthy-e2e-* namespaces / test images / temp dir after clean pass.
	if [ "$suite_namespace_mode" = exact ]; then
		if kubectl --context "$GOAUTHY_E2E_KIRI_CONTEXT" get namespace "$GOAUTHY_E2E_NAMESPACE" >/dev/null 2>&1; then
			echo "leftover namespace detected: $GOAUTHY_E2E_NAMESPACE" >&2
			exit 1
		fi
	else
		leftover_prefix_ns=$(kubectl --context "$GOAUTHY_E2E_KIRI_CONTEXT" get namespaces -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null | grep "^${GOAUTHY_E2E_NAMESPACE_PREFIX}-" || true)
		if [ -n "$leftover_prefix_ns" ]; then
			echo "leftover namespaces detected: $leftover_prefix_ns" >&2
			exit 1
		fi
	fi
	leftover_ns=$(kubectl --context "$GOAUTHY_E2E_KIRI_CONTEXT" get namespaces -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null | grep '^goauthy-e2e-' || true)
	if [ -n "$leftover_ns" ]; then
		echo "leftover goauthy-e2e namespaces detected: $leftover_ns" >&2
		exit 1
	fi
	if [ "$suite_owns_image" = true ]; then
		leftover_ctr=$(docker_kiri exec "$GOAUTHY_E2E_KIRI_CONTAINER" ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images ls -q 2>/dev/null | awk -v img="$GOAUTHY_E2E_IMAGE" '$0 == img || $0 == "docker.io/library/" img || $0 == "docker.io/" img { print }' || true)
		if [ -n "$leftover_ctr" ]; then
			echo "leftover test images in kiri-k8s containerd: $leftover_ctr" >&2
			exit 1
		fi
		leftover_docker=$(docker_kiri images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | awk -v img="$GOAUTHY_E2E_IMAGE" '$0 == img { print }' || true)
		if [ -n "$leftover_docker" ]; then
			echo "leftover test images in docker: $leftover_docker" >&2
			exit 1
		fi
	fi

	rm -rf "$work_dir"
	[ ! -e "$work_dir" ] || { echo "temp dir cleanup failed: $work_dir" >&2; exit 1; }
	work_dir=
	e2e_port_lock_release
	lock_acquired=false
}

case "$mode" in
	--compile)
		run_compile
		;;
	--non-kiri)
		run_compile
		run_non_kiri
		;;
	--kiri-k8s)
		validate_port
		run_compile
		run_kiri_k8s
		;;
	--all)
		validate_port
		run_compile
		run_non_kiri
		run_kiri_k8s
		;;
esac
