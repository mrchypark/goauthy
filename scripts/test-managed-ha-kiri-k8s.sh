#!/bin/sh
# Live 3-pod kiri-k8s validation for GoAuthy Managed HA (rhiza v0.27.6).
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

KUBE_CONTEXT=${KIRI_KUBE_CONTEXT:-kiri}
DOCKER_CONTEXT_NAME=${KIRI_DOCKER_CONTEXT:-kiri}
KIRI_CONTAINER=${KIRI_CONTAINER_NAME:-kiri-k8s}
RUN_ID=${GOAUTHY_M4_RUN_ID:-$$-$(date +%s)}
NAMESPACE=${GOAUTHY_M4_NAMESPACE:-goauthy-m4-${RUN_ID}}
VERSITY_HOST_PATH="/var/lib/goauthy-versity-data-${RUN_ID}"
VERSITY_IMAGE=${VERSITY_IMAGE:-versity/versitygw:v1.8.0}
BASE_PORT=${GOAUTHY_E2E_PORT:-18980}
IMAGE_TAG=${GOAUTHY_M4_IMAGE:-goauthy:m4-${RUN_ID}}

DCR_TOKEN='ha-software-statement-registration-token-0123456789'
RETIRE_API_KEY='retirement-operator$RetirementOperatorKey0000000000000000000000000000000000000000000'

WORK_DIR=
LOCK_ACQUIRED=false
NAMESPACE_CREATED=false
CRD_CREATED=false
IMAGE_CREATED=false
CTR_IMAGE_IMPORTED=false
HOST_PATH_CREATED=false
PF_PIDS=

log() {
	printf '[test-managed-ha-kiri-k8s] %s\n' "$*"
}

die() {
	printf '[test-managed-ha-kiri-k8s] ERROR: %s\n' "$*" >&2
	exit 1
}

stop_port_forwards() {
	if [ -n "$PF_PIDS" ]; then
		for pid in $PF_PIDS; do
			kill "$pid" >/dev/null 2>&1 || true
			wait "$pid" >/dev/null 2>&1 || true
		done
		PF_PIDS=
	fi
}

cleanup_kiri_resources() {
	clean_rc=0
	if [ "$NAMESPACE_CREATED" = true ] && command -v kubectl >/dev/null 2>&1; then
		kubectl --context "$KUBE_CONTEXT" delete namespace "$NAMESPACE" --ignore-not-found=true --wait=true --timeout=180s >/dev/null 2>&1 || clean_rc=1
		NAMESPACE_CREATED=false
	fi
	if [ "$HOST_PATH_CREATED" = true ] && command -v docker >/dev/null 2>&1; then
		case "$VERSITY_HOST_PATH" in
			/var/lib/goauthy-versity-data-?*)
				docker --context "$DOCKER_CONTEXT_NAME" exec "$KIRI_CONTAINER" rm -rf "$VERSITY_HOST_PATH" >/dev/null 2>&1 || clean_rc=1
				;;
		esac
		HOST_PATH_CREATED=false
	fi
	if [ "$CRD_CREATED" = true ] && command -v kubectl >/dev/null 2>&1; then
		existing_crs=$(kubectl --context "$KUBE_CONTEXT" get rhizaclusters -A -o name 2>/dev/null || true)
		if [ -z "$existing_crs" ]; then
			kubectl --context "$KUBE_CONTEXT" delete crd/rhizaclusters.rhiza.mrchypark.dev --ignore-not-found=true --wait=true >/dev/null 2>&1 || clean_rc=1
		fi
		CRD_CREATED=false
	fi
	if [ "$CTR_IMAGE_IMPORTED" = true ] && [ -z "${GOAUTHY_M4_IMAGE:-}" ] && command -v docker >/dev/null 2>&1; then
		for ref in $(docker --context "$DOCKER_CONTEXT_NAME" exec "$KIRI_CONTAINER" ctr -n k8s.io images ls -q 2>/dev/null || true); do
			case "$ref" in
				"$IMAGE_TAG"|"docker.io/library/$IMAGE_TAG"|"docker.io/$IMAGE_TAG")
					docker --context "$DOCKER_CONTEXT_NAME" exec "$KIRI_CONTAINER" ctr -n k8s.io images rm "$ref" >/dev/null 2>&1 || clean_rc=1
					;;
			esac
		done
		CTR_IMAGE_IMPORTED=false
	fi
	if [ "$IMAGE_CREATED" = true ] && [ -z "${GOAUTHY_M4_IMAGE:-}" ] && command -v docker >/dev/null 2>&1; then
		docker --context "$DOCKER_CONTEXT_NAME" rmi -f "$IMAGE_TAG" >/dev/null 2>&1 || true
		IMAGE_CREATED=false
	fi
	return "$clean_rc"
}

cleanup() {
	rc=$?
	trap - 0 1 2 15
	stop_port_forwards
	cleanup_kiri_resources || rc=1
	if [ -n "$WORK_DIR" ] && [ -e "$WORK_DIR" ]; then
		rm -rf "$WORK_DIR" || rc=1
	fi
	if [ "$LOCK_ACQUIRED" = true ]; then
		e2e_port_lock_release || rc=1
		LOCK_ACQUIRED=false
	fi
	exit "$rc"
}

trap cleanup 0 1 2 15

for tool in kiri docker kubectl kustomize curl jq awk shasum; do
	command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done

case "$BASE_PORT" in ''|*[!0-9]*) die "GOAUTHY_E2E_PORT must be numeric: $BASE_PORT" ;; esac
[ "$BASE_PORT" -ge 1024 ] && [ "$BASE_PORT" -le 65532 ] || die "GOAUTHY_E2E_PORT out of range: $BASE_PORT"

case "$RUN_ID" in
	''|*[!a-z0-9-]*) die "GOAUTHY_M4_RUN_ID must be lowercase alphanumeric/hyphen: $RUN_ID" ;;
esac
case "$NAMESPACE" in
	''|*[!a-z0-9-]*) die "NAMESPACE must be lowercase DNS label: $NAMESPACE" ;;
esac

if [ -n "${KIRI_KUBECONFIG:-}" ]; then
	export KUBECONFIG="$KIRI_KUBECONFIG"
elif [ -f "$HOME/.kiri/kubeconfig" ]; then
	export KUBECONFIG="$HOME/.kiri/kubeconfig"
fi

KIRI_STATUS_JSON=$(kiri k8s status --json 2>/dev/null) || die "failed to query kiri k8s status"
printf '%s\n' "$KIRI_STATUS_JSON" | jq -e '.state == "running"' >/dev/null 2>&1 || \
	die "kiri-k8s is not running: $KIRI_STATUS_JSON (start it with 'kiri k8s start')"

kubectl --context "$KUBE_CONTEXT" get nodes >/dev/null 2>&1 || die "kubectl --context $KUBE_CONTEXT cannot reach cluster"

if kubectl --context "$KUBE_CONTEXT" get namespace "$NAMESPACE" >/dev/null 2>&1; then
	die "refusing to reuse existing namespace: $NAMESPACE"
fi
if docker --context "$DOCKER_CONTEXT_NAME" exec "$KIRI_CONTAINER" test -e "$VERSITY_HOST_PATH" >/dev/null 2>&1; then
	die "refusing to reuse existing hostPath inside $KIRI_CONTAINER: $VERSITY_HOST_PATH"
fi

DOCKER_CONTEXT="$DOCKER_CONTEXT_NAME" "$ROOT/scripts/e2e-preflight.sh" host-capacity
"$ROOT/scripts/e2e-preflight.sh" kiri-inotify
. "$ROOT/scripts/e2e-port-lock.sh"
e2e_port_lock_acquire
LOCK_ACQUIRED=true

WORK_DIR=$(mktemp -d)

log "Building container image $IMAGE_TAG (docker context: $DOCKER_CONTEXT_NAME)"
if ! DOCKER_BUILDKIT=1 docker --context "$DOCKER_CONTEXT_NAME" build --load --tag "$IMAGE_TAG" "$ROOT"; then
	log "Retrying container image build with DOCKER_BUILDKIT=0"
	DOCKER_BUILDKIT=0 docker --context "$DOCKER_CONTEXT_NAME" build --tag "$IMAGE_TAG" "$ROOT"
fi
docker --context "$DOCKER_CONTEXT_NAME" image inspect "$IMAGE_TAG" >/dev/null 2>&1 || die "built image $IMAGE_TAG not found in docker context $DOCKER_CONTEXT_NAME"
IMAGE_CREATED=true

log "Importing $IMAGE_TAG into $KIRI_CONTAINER containerd (k8s.io)"
docker --context "$DOCKER_CONTEXT_NAME" save "$IMAGE_TAG" | docker --context "$DOCKER_CONTEXT_NAME" exec -i "$KIRI_CONTAINER" ctr -n k8s.io images import - >/dev/null
CTR_IMAGE_IMPORTED=true

if ! docker --context "$DOCKER_CONTEXT_NAME" exec "$KIRI_CONTAINER" ctr -n k8s.io images ls -q | grep -Eq "^(docker\.io/)?${VERSITY_IMAGE}$"; then
	log "Importing $VERSITY_IMAGE into $KIRI_CONTAINER containerd (k8s.io)"
	if ! docker --context "$DOCKER_CONTEXT_NAME" image inspect "$VERSITY_IMAGE" >/dev/null 2>&1; then
		docker --context "$DOCKER_CONTEXT_NAME" pull "$VERSITY_IMAGE"
	fi
	docker --context "$DOCKER_CONTEXT_NAME" save "$VERSITY_IMAGE" | docker --context "$DOCKER_CONTEXT_NAME" exec -i "$KIRI_CONTAINER" ctr -n k8s.io images import - >/dev/null
fi

log "Rendering deploy/managed-ha manifests for isolated namespace $NAMESPACE"
kustomize build "$ROOT/deploy/managed-ha" >"$WORK_DIR/rendered.yaml"

awk -v crd_out="$WORK_DIR/crd.yaml" -v ns_out="$WORK_DIR/namespaced-raw.yaml" '
	function flush_doc() {
		if (doc == "") return
		if (is_crd) {
			if (crd_seen) printf "---\n" >> crd_out
			printf "%s", doc >> crd_out
			crd_seen = 1
		} else {
			if (ns_seen) printf "---\n" >> ns_out
			printf "%s", doc >> ns_out
			ns_seen = 1
		}
		doc = ""
		is_crd = 0
	}
	/^---[[:space:]]*$/ { flush_doc(); next }
	{
		doc = doc $0 ORS
		if ($0 ~ /^kind:[[:space:]]*CustomResourceDefinition[[:space:]]*$/) {
			is_crd = 1
		}
	}
	END { flush_doc() }
' "$WORK_DIR/rendered.yaml"

awk -v ns="$NAMESPACE" -v host_path="$VERSITY_HOST_PATH" -v img="$IMAGE_TAG" -v port="$BASE_PORT" '
	/^---[[:space:]]*$/ {
		doc_kind = ""
		in_metadata = 0
		print
		next
	}
	/^kind:[[:space:]]*/ {
		doc_kind = $0
		sub(/^kind:[[:space:]]*/, "", doc_kind)
		sub(/[[:space:]]*$/, "", doc_kind)
		print
		next
	}
	/^metadata:[[:space:]]*$/ {
		in_metadata = 1
		print
		next
	}
	{
		if (in_metadata && $0 !~ /^  /) {
			in_metadata = 0
		}
		line = $0
		if (doc_kind == "Namespace" && in_metadata && line ~ /^  name:[[:space:]]*goauthy[[:space:]]*$/) {
			line = "  name: " ns
		} else if (line ~ /^[[:space:]]*namespace:[[:space:]]*goauthy[[:space:]]*$/) {
			sub(/namespace:[[:space:]]*goauthy[[:space:]]*$/, "namespace: " ns, line)
		}
		gsub(/versity\.goauthy\.svc\.cluster\.local/, "versity." ns ".svc.cluster.local", line)
		gsub(/\/var\/lib\/goauthy-versity-data/, host_path, line)
		gsub(/goauthy:e2e/, img, line)
		gsub(/http:\/\/127\.0\.0\.1:18080/, "http://127.0.0.1:" port, line)
		print line
	}
' "$WORK_DIR/namespaced-raw.yaml" >"$WORK_DIR/namespaced.yaml"

if grep -Eq '^[[:space:]]*namespace:[[:space:]]*goauthy[[:space:]]*$' "$WORK_DIR/namespaced.yaml" || \
   grep -Fq 'versity.goauthy.svc.cluster.local' "$WORK_DIR/namespaced.yaml" || \
   grep -Fq 'goauthy:e2e' "$WORK_DIR/namespaced.yaml" || \
   grep -Fq 'http://127.0.0.1:18080' "$WORK_DIR/namespaced.yaml"; then
	die "rendered manifest rewrite missed a default reference"
fi

if kubectl --context "$KUBE_CONTEXT" get crd/rhizaclusters.rhiza.mrchypark.dev >/dev/null 2>&1; then
	CRD_CREATED=false
else
	CRD_CREATED=true
fi

log "Applying RhizaCluster CRD and waiting for Established"
kubectl --context "$KUBE_CONTEXT" apply -f "$WORK_DIR/crd.yaml"
crd_deadline=$(( $(date +%s) + 60 ))
crd_established=false
crd_status=
while [ "$(date +%s)" -lt "$crd_deadline" ]; do
	crd_status=$(kubectl --context "$KUBE_CONTEXT" get crd rhizaclusters.rhiza.mrchypark.dev -o 'jsonpath={.status.conditions[?(@.type=="Established")].status}' 2>/dev/null || true)
	if [ "$crd_status" = "True" ]; then
		crd_established=true
		break
	fi
	sleep 1
done
[ "$crd_established" = true ] || die "timed out waiting for CRD rhizaclusters.rhiza.mrchypark.dev Established=True (last=${crd_status:-<empty>})"

log "Applying managed HA manifests in namespace $NAMESPACE"
NAMESPACE_CREATED=true
HOST_PATH_CREATED=true
kubectl --context "$KUBE_CONTEXT" apply -f "$WORK_DIR/namespaced.yaml"

log "Waiting for statefulset/versity, job/versity-init, and job/goauthy-managed-bootstrap"
kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" rollout status statefulset/versity --timeout=180s
kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" wait --for=condition=complete job/versity-init --timeout=180s
kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" wait --for=condition=complete job/goauthy-managed-bootstrap --timeout=300s

wait_three_ready_pods() {
	deadline=$(( $(date +%s) + 300 ))
	while [ "$(date +%s)" -lt "$deadline" ]; do
		pods_json=$(kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" get pods -l rhiza.mrchypark.dev/generation=0 -o json 2>/dev/null || true)
		if [ -n "$pods_json" ]; then
			ready_names=$(printf '%s\n' "$pods_json" | jq -r '
				[ .items[]
				  | select(.metadata.deletionTimestamp == null)
				  | select(any(.status.conditions[]?; .type == "Ready" and .status == "True"))
				  | .metadata.name
				] | sort | .[]
			' 2>/dev/null || true)
			count=$(printf '%s\n' "$ready_names" | awk 'NF { c++ } END { print c + 0 }')
			if [ "$count" -eq 3 ]; then
				POD0=$(printf '%s\n' "$ready_names" | sed -n '1p')
				POD1=$(printf '%s\n' "$ready_names" | sed -n '2p')
				POD2=$(printf '%s\n' "$ready_names" | sed -n '3p')
				return 0
			fi
		fi
		sleep 2
	done
	kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" get pods -o wide >&2 || true
	kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" get rhizacluster -o yaml >&2 || true
	die "timed out waiting for 3 Ready managed HA pods"
}

start_port_forwards() {
	stop_port_forwards
	P0=$BASE_PORT
	P1=$((BASE_PORT + 1))
	P2=$((BASE_PORT + 2))
	kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" port-forward --address=127.0.0.1 "pod/$POD0" "$P0:8080" >"$WORK_DIR/pf-$P0.log" 2>&1 &
	PF_PIDS="$!"
	kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" port-forward --address=127.0.0.1 "pod/$POD1" "$P1:8080" >"$WORK_DIR/pf-$P1.log" 2>&1 &
	PF_PIDS="$PF_PIDS $!"
	kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" port-forward --address=127.0.0.1 "pod/$POD2" "$P2:8080" >"$WORK_DIR/pf-$P2.log" 2>&1 &
	PF_PIDS="$PF_PIDS $!"

	for port in "$P0" "$P1" "$P2"; do
		deadline=$(( $(date +%s) + 60 ))
		ok=false
		last_code=
		while [ "$(date +%s)" -lt "$deadline" ]; do
			last_code=$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/livez" 2>/dev/null || true)
			if [ "$last_code" = "204" ]; then
				ok=true
				break
			fi
			sleep 1
		done
		if [ "$ok" != true ]; then
			cat "$WORK_DIR/pf-$port.log" >&2 || true
			kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" get pods -o wide >&2 || true
			die "port-forward to 127.0.0.1:$port did not become reachable (last_code=$last_code)"
		fi
	done
}

wait_all_readyz() {
	for port in "$P0" "$P1" "$P2"; do
		deadline=$(( $(date +%s) + 120 ))
		ok=false
		code=
		while [ "$(date +%s)" -lt "$deadline" ]; do
			code=$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/readyz" 2>/dev/null || true)
			if [ "$code" = "204" ]; then
				ok=true
				break
			fi
			sleep 1
		done
		[ "$ok" = true ] || die "pod on 127.0.0.1:$port did not reach /readyz 204 (last=$code)"
	done
}

managed_node_id() {
	pod_uid=$1
	hash=$(printf 'rhiza-managed-node-v1\0%s' "$pod_uid" | shasum -a 256 | awk '{print $1}')
	printf 'rhiza-n-%s' "$hash"
}

dcr_register() {
	url=$1
	idem=$2
	out_file=$3
	curl --noproxy '*' -sS -o "$out_file" -w '%{http_code}' \
		-X POST "$url/oidc/register" \
		-H 'Content-Type: application/json' \
		-H "Authorization: Bearer $DCR_TOKEN" \
		-H "Idempotency-Key: $idem" \
		-d '{"client_name":"m4-kiri-ha-client","redirect_uris":[],"grant_types":["client_credentials"],"response_types":[],"token_endpoint_auth_method":"client_secret_basic"}'
}

wait_three_ready_pods
log "Initial 3 Ready pods: $POD0, $POD1, $POD2"
start_port_forwards
wait_all_readyz

log "Verifying RhizaCluster status, emptyDir volumes, and identical JWKS"
CR_JSON=$(kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" get rhizacluster goauthy -o json)
printf '%s\n' "$CR_JSON" | jq -e '
	.spec.applicationProtocol == "rhiza-managed-request-append-only/v1"
	and .status.applicationInit.state == "Consumed"
	and (.status.bootstrapPlan.members | length) == 3
' >/dev/null || die "RhizaCluster status check failed: $CR_JSON"

PODS_JSON=$(kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" get pods -l rhiza.mrchypark.dev/generation=0 -o json)
printf '%s\n' "$PODS_JSON" | jq -e '
	(.items | length) == 3
	and all(.items[]; any(.spec.volumes[]; .name == "rhiza-data" and has("emptyDir")) and (any(.spec.volumes[]; has("persistentVolumeClaim")) | not))
' >/dev/null || die "GoAuthy pods must use emptyDir and zero PVCs"

curl --noproxy '*' -fsS "http://127.0.0.1:$P0/oidc/jwks.json" >"$WORK_DIR/jwks0.json"
curl --noproxy '*' -fsS "http://127.0.0.1:$P1/oidc/jwks.json" >"$WORK_DIR/jwks1.json"
curl --noproxy '*' -fsS "http://127.0.0.1:$P2/oidc/jwks.json" >"$WORK_DIR/jwks2.json"
cmp -s "$WORK_DIR/jwks0.json" "$WORK_DIR/jwks1.json" || die "JWKS mismatch between pod 0 and pod 1"
cmp -s "$WORK_DIR/jwks0.json" "$WORK_DIR/jwks2.json" || die "JWKS mismatch between pod 0 and pod 2"

log "Testing ResolveExecute / RequestStatus S3 outage & recovery flow"
kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" scale statefulset/versity --replicas=0
kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" wait --for=delete pod/versity-0 --timeout=120s >/dev/null 2>&1 || true
if kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" get pod/versity-0 >/dev/null 2>&1; then
	die "pod/versity-0 still present after scaling statefulset/versity to 0"
fi

OUTAGE_CODE=$(dcr_register "http://127.0.0.1:$P0" "m4-s3-outage-1" "$WORK_DIR/dcr-outage.json" || true)
[ "$OUTAGE_CODE" != "201" ] || die "DCR unexpectedly succeeded (201) during S3 outage"

kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" scale statefulset/versity --replicas=1
kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" rollout status statefulset/versity --timeout=180s
wait_all_readyz

RECOVER_CODE=$(dcr_register "http://127.0.0.1:$P0" "m4-s3-recover-1" "$WORK_DIR/dcr-recover.json")
[ "$RECOVER_CODE" = "201" ] || die "post-S3-restore DCR failed with HTTP $RECOVER_CODE: $(cat "$WORK_DIR/dcr-recover.json")"
CLIENT_ID=$(jq -r '.client_id' "$WORK_DIR/dcr-recover.json")
REG_TOKEN=$(jq -r '.registration_access_token' "$WORK_DIR/dcr-recover.json")
[ -n "$CLIENT_ID" ] && [ "$CLIENT_ID" != "null" ] || die "missing client_id from DCR"

REPLAY_CODE=$(dcr_register "http://127.0.0.1:$P1" "m4-s3-recover-1" "$WORK_DIR/dcr-replay.json")
[ "$REPLAY_CODE" = "201" ] || [ "$REPLAY_CODE" = "200" ] || die "idempotent DCR replay failed with HTTP $REPLAY_CODE"
REPLAY_CLIENT_ID=$(jq -r '.client_id' "$WORK_DIR/dcr-replay.json")
[ "$REPLAY_CLIENT_ID" = "$CLIENT_ID" ] || die "idempotent DCR replay returned different client_id ($REPLAY_CLIENT_ID != $CLIENT_ID)"

for port in "$P0" "$P1" "$P2"; do
	g_code=$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $REG_TOKEN" "http://127.0.0.1:$port/oidc/register/$CLIENT_ID")
	[ "$g_code" = "200" ] || die "cross-pod GET /oidc/register/$CLIENT_ID on port $port returned $g_code"
done

log "Testing emptyDir Pod replacement ($POD0) & voter recovery"
OLD_UID=$(kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" get pod "$POD0" -o 'jsonpath={.metadata.uid}')
OLD_NODE_ID=$(managed_node_id "$OLD_UID")

stop_port_forwards
kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" delete pod "$POD0" --wait=true --timeout=180s
wait_three_ready_pods
log "Post-replacement 3 Ready pods: $POD0, $POD1, $POD2"
start_port_forwards
wait_all_readyz

for pod in "$POD0" "$POD1" "$POD2"; do
	logs=$(kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" logs "pod/$pod" 2>&1 || true)
	if printf '%s\n' "$logs" | grep -Eq 'voter_state|ErrVoterStateLost'; then
		die "pod $pod hit ErrVoterStateLost:\n$logs"
	fi
done

UID0=$(kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" get pod "$POD0" -o 'jsonpath={.metadata.uid}')
UID1=$(kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" get pod "$POD1" -o 'jsonpath={.metadata.uid}')
UID2=$(kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" get pod "$POD2" -o 'jsonpath={.metadata.uid}')
NID0=$(managed_node_id "$UID0")
NID1=$(managed_node_id "$UID1")
NID2=$(managed_node_id "$UID2")
LIVE_SORTED=$(printf '%s\n%s\n%s\n' "$NID0" "$NID1" "$NID2" | sort | jq -R . | jq -s .)

repair_deadline=$(( $(date +%s) + 60 ))
CR_REPAIR_JSON=
while [ "$(date +%s)" -lt "$repair_deadline" ]; do
	CR_REPAIR_JSON=$(kubectl --context "$KUBE_CONTEXT" -n "$NAMESPACE" get rhizacluster goauthy -o json)
	if printf '%s\n' "$CR_REPAIR_JSON" | jq -e '.status.repair.state == "Completed"' >/dev/null 2>&1; then
		break
	fi
	sleep 2
done

printf '%s\n' "$CR_REPAIR_JSON" | jq -e --arg old "$OLD_NODE_ID" --argjson live "$LIVE_SORTED" '
	.status.repair.state == "Completed"
	and .status.repair.plan.sequence == "addThenRemove"
	and ((.status.repair.completion.finalVoterIDs | sort) == $live)
	and ((.status.repair.completion.finalVoterIDs | index($old)) == null)
' >/dev/null || die "RhizaCluster repair validation failed: $(printf '%s' "$CR_REPAIR_JSON" | jq '.status.repair')"

curl --noproxy '*' -fsS "http://127.0.0.1:$P0/oidc/jwks.json" >"$WORK_DIR/jwks_post0.json"
curl --noproxy '*' -fsS "http://127.0.0.1:$P1/oidc/jwks.json" >"$WORK_DIR/jwks_post1.json"
curl --noproxy '*' -fsS "http://127.0.0.1:$P2/oidc/jwks.json" >"$WORK_DIR/jwks_post2.json"
cmp -s "$WORK_DIR/jwks0.json" "$WORK_DIR/jwks_post0.json" || die "post-replacement JWKS mismatch on pod 0"
cmp -s "$WORK_DIR/jwks0.json" "$WORK_DIR/jwks_post1.json" || die "post-replacement JWKS mismatch on pod 1"
cmp -s "$WORK_DIR/jwks0.json" "$WORK_DIR/jwks_post2.json" || die "post-replacement JWKS mismatch on pod 2"

log "Verifying post-replacement DCR and master_key_retirement/prepare live membership"
POST_DCR_CODE=$(dcr_register "http://127.0.0.1:$P0" "m4-post-replace-1" "$WORK_DIR/dcr-post.json")
[ "$POST_DCR_CODE" = "201" ] || die "post-replacement DCR failed with HTTP $POST_DCR_CODE"
POST_CLIENT_ID=$(jq -r '.client_id' "$WORK_DIR/dcr-post.json")
POST_REG_TOKEN=$(jq -r '.registration_access_token' "$WORK_DIR/dcr-post.json")
for port in "$P0" "$P1" "$P2"; do
	g_code=$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $POST_REG_TOKEN" "http://127.0.0.1:$port/oidc/register/$POST_CLIENT_ID")
	[ "$g_code" = "200" ] || die "post-replacement GET /oidc/register/$POST_CLIENT_ID on port $port returned $g_code"
done

RETIRE_CODE=$(curl --noproxy '*' -sS -o "$WORK_DIR/retire.json" -w '%{http_code}' \
	-X POST "http://127.0.0.1:$P0/auth/v1/master_key_retirement/prepare" \
	-H 'Content-Type: application/json' \
	-H "Authorization: API-Key $RETIRE_API_KEY" \
	-d '{"epoch":1,"old_key_id":"dev-1","replacement_key_id":"dev-2"}')
[ "$RETIRE_CODE" = "200" ] || die "master_key_retirement/prepare failed with HTTP $RETIRE_CODE: $(cat "$WORK_DIR/retire.json")"
jq -e --argjson live "$LIVE_SORTED" '(.membership | sort) == $live' "$WORK_DIR/retire.json" >/dev/null || \
	die "retirement prepare membership mismatch: $(cat "$WORK_DIR/retire.json") vs $LIVE_SORTED"

log "Cleaning up isolated kiri-k8s resources ($NAMESPACE) and verifying zero leftovers"
stop_port_forwards
cleanup_kiri_resources
rm -rf "$WORK_DIR"
WORK_DIR=
e2e_port_lock_release
LOCK_ACQUIRED=false

if kubectl --context "$KUBE_CONTEXT" get namespace "$NAMESPACE" >/dev/null 2>&1; then
	die "leftover namespace detected: $NAMESPACE"
fi
if docker --context "$DOCKER_CONTEXT_NAME" exec "$KIRI_CONTAINER" test -e "$VERSITY_HOST_PATH" >/dev/null 2>&1; then
	die "leftover hostPath detected inside $KIRI_CONTAINER: $VERSITY_HOST_PATH"
fi
if [ -z "${GOAUTHY_M4_IMAGE:-}" ]; then
	for ref in $(docker --context "$DOCKER_CONTEXT_NAME" exec "$KIRI_CONTAINER" ctr -n k8s.io images ls -q 2>/dev/null || true); do
		case "$ref" in
			"$IMAGE_TAG"|"docker.io/library/$IMAGE_TAG"|"docker.io/$IMAGE_TAG")
				die "leftover image detected in $KIRI_CONTAINER containerd: $ref"
				;;
		esac
	done
fi
kiri k8s status --json | jq -e '.state == "running"' >/dev/null 2>&1 || \
	die "kiri-k8s is no longer running after cleanup"

log "Live 3-pod kiri-k8s Managed HA validation PASSED with zero leftovers"
