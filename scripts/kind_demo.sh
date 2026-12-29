#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

export PATH="$HOME/.local/bin:$REPO_ROOT/.venv/bin:$PATH"

CLUSTER_NAME="kubeops-local"
KUBE_CONTEXT="kind-${CLUSTER_NAME}"
CHART_DIR="charts/inventory-app"
BACKEND_IMAGE="kubeops-backend:local"
FRONTEND_IMAGE="kubeops-frontend:local"

PF_PID=""
SECRET_VALUES_FILE=""
ACTIVE_SLUG=""
ACTIVE_NS=""
DEPLOY_SUCCEEDED=false
ROLLBACK_ARMED=false

usage() {
  echo "Usage:" >&2
  echo "  $0 up" >&2
  echo "  $0 deploy <app_slug> [ttl_hours] [environment] [fault_injection]" >&2
  echo "  $0 destroy <app_slug>" >&2
  echo "  $0 down" >&2
  exit 2
}

validate_slug() {
  local slug="$1"
  if [[ ! "$slug" =~ ^[a-z][a-z0-9-]{1,22}[a-z0-9]$ ]]; then
    echo "ERROR: invalid app_slug '$slug' (must match ^[a-z][a-z0-9-]{1,22}[a-z0-9]$)" >&2
    exit 2
  fi
}

cleanup_port_forward() {
  if [[ -n "$PF_PID" ]]; then
    kill "$PF_PID" >/dev/null 2>&1 || true
    wait "$PF_PID" >/dev/null 2>&1 || true
    PF_PID=""
  fi
}

cleanup_secret_file() {
  if [[ -n "$SECRET_VALUES_FILE" && -f "$SECRET_VALUES_FILE" ]]; then
    rm -f "$SECRET_VALUES_FILE"
    SECRET_VALUES_FILE=""
  fi
}

targeted_destroy() {
  local slug="$1"
  local ns="app-${slug}"
  helm uninstall "$slug" --kube-context "$KUBE_CONTEXT" -n "$ns" >/dev/null 2>&1 || true
  kubectl --context "$KUBE_CONTEXT" delete namespace "$ns" --ignore-not-found --wait=true >/dev/null 2>&1 || true
}

on_exit() {
  local exit_code=$?
  trap - EXIT
  cleanup_port_forward
  cleanup_secret_file
  if [[ "$ROLLBACK_ARMED" == "true" && "$DEPLOY_SUCCEEDED" != "true" && -n "$ACTIVE_SLUG" ]]; then
    echo "Deployment failed for ${ACTIVE_NS}; performing targeted rollback..." >&2
    targeted_destroy "$ACTIVE_SLUG"
    echo "ROLLED_BACK"
    if (( exit_code == 0 )); then
      exit_code=1
    fi
  fi
  exit "$exit_code"
}

cmd_up() {
  local clusters=""
  clusters="$(kind get clusters 2>/dev/null)"
  if ! grep -Fxq "$CLUSTER_NAME" <<< "$clusters"; then
    kind create cluster --name "$CLUSTER_NAME"
  fi
  docker build -t "$BACKEND_IMAGE" app/backend
  docker build -t "$FRONTEND_IMAGE" app/frontend
  kind load docker-image "$BACKEND_IMAGE" --name "$CLUSTER_NAME"
  kind load docker-image "$FRONTEND_IMAGE" --name "$CLUSTER_NAME"
  echo "UP_OK"
}

cmd_deploy() {
  local app_slug="${1:-}"
  local ttl_hours="${2:-2}"
  local environment="${3:-dev}"
  local fault_injection="${4:-false}"

  if [[ -z "$app_slug" ]]; then
    usage
  fi
  validate_slug "$app_slug"

  if [[ ! "$ttl_hours" =~ ^[0-9]+$ ]] || (( ttl_hours < 1 || ttl_hours > 72 )); then
    echo "ERROR: ttl_hours must be an integer between 1 and 72 (got '$ttl_hours')" >&2
    exit 2
  fi

  case "$environment" in
    dev|staging|prod) ;;
    *)
      echo "ERROR: environment must be dev, staging, or prod (got '$environment')" >&2
      exit 2
      ;;
  esac

  case "$fault_injection" in
    true|false) ;;
    *)
      echo "ERROR: fault_injection must be true or false (got '$fault_injection')" >&2
      exit 2
      ;;
  esac

  ACTIVE_SLUG="$app_slug"
  ACTIVE_NS="app-${app_slug}"
  ROLLBACK_ARMED=true
  trap on_exit EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  local expires_at=""
  expires_at="$(python3 - "$ttl_hours" <<'PY'
import datetime
import sys

hours = int(sys.argv[1])
ts = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=hours)
print(ts.strftime("%Y-%m-%dT%H:%M:%SZ"))
PY
)"

  SECRET_VALUES_FILE="$(mktemp)"
  chmod 600 "$SECRET_VALUES_FILE"
  python3 - "$SECRET_VALUES_FILE" <<'PY'
import json
import os
import secrets
import string
import sys

alphabet = string.ascii_letters + string.digits
password = "".join(secrets.choice(alphabet) for _ in range(24))
path = sys.argv[1]
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    json.dump({"postgres": {"password": password}}, f)
PY

  local common_helm_args=(
    --set-string "appName=${app_slug}"
    --set-string "team=platform"
    --set-string "environment=${environment}"
    --set "ttlHours=${ttl_hours}"
    --set-string "expiresAt=${expires_at}"
    --set "faultInjection=${fault_injection}"
    --set-string "frontend.serviceType=NodePort"
    --set-string "images.backend.pullPolicy=IfNotPresent"
    --set-string "images.frontend.pullPolicy=IfNotPresent"
  )

  # Apply the chart-rendered Namespace first so kubeops.io/* labels/annotations
  # have a single source of truth while the Helm release stays inside app-<slug>.
  helm template "$app_slug" "$CHART_DIR" \
    --kube-context "$KUBE_CONTEXT" \
    --show-only templates/namespace.yaml \
    -f "$SECRET_VALUES_FILE" \
    "${common_helm_args[@]}" \
    --set "createNamespace=true" \
    | kubectl --context "$KUBE_CONTEXT" apply -f -

  helm upgrade --install "$app_slug" "$CHART_DIR" \
    --kube-context "$KUBE_CONTEXT" \
    --namespace "$ACTIVE_NS" \
    -f "$SECRET_VALUES_FILE" \
    "${common_helm_args[@]}" \
    --set "createNamespace=false" \
    --wait \
    --timeout 180s

  cleanup_secret_file

  local local_port=""
  local_port="$(python3 - <<'PY'
import socket

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.bind(("127.0.0.1", 0))
    print(s.getsockname()[1])
PY
)"

  kubectl --context "$KUBE_CONTEXT" port-forward -n "$ACTIVE_NS" "svc/${app_slug}-frontend" "${local_port}:8080" >/dev/null 2>&1 &
  PF_PID=$!

  local smoke_out=""
  smoke_out="$(bash "$REPO_ROOT/scripts/smoke_crud.sh" "http://127.0.0.1:${local_port}")"
  if ! grep -Fq "SMOKE_CRUD_OK" <<< "$smoke_out"; then
    echo "ERROR: smoke test did not return SMOKE_CRUD_OK sentinel" >&2
    exit 1
  fi

  DEPLOY_SUCCEEDED=true
  echo "FRONT_URL=http://127.0.0.1:${local_port}"
  echo "API_URL=http://127.0.0.1:${local_port}"
  echo "DEPLOY_OK"
}

cmd_destroy() {
  local app_slug="${1:-}"
  if [[ -z "$app_slug" ]]; then
    usage
  fi
  validate_slug "$app_slug"
  targeted_destroy "$app_slug"
  echo "DESTROY_OK"
}

cmd_down() {
  kind delete cluster --name "$CLUSTER_NAME"
  echo "DOWN_OK"
}

main() {
  local cmd="${1:-}"
  if [[ -z "$cmd" ]]; then
    usage
  fi
  shift

  case "$cmd" in
    up)
      cmd_up "$@"
      ;;
    deploy)
      cmd_deploy "$@"
      ;;
    destroy)
      cmd_destroy "$@"
      ;;
    down)
      cmd_down "$@"
      ;;
    *)
      usage
      ;;
  esac
}

main "$@"
