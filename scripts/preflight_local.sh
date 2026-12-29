#!/usr/bin/env bash
set -euo pipefail

trap 'rc=$?; if (( rc == 130 || rc == 143 )); then echo "Preflight interrupted (exit $rc)." >&2; fi' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

export PATH="$HOME/.local/bin:$REPO_ROOT/.venv/bin:$PATH"

failed_checks=()
total_checks=0

first_matching_line() {
  local text="$1"
  local prefix="${2:-}"
  local line=""
  local stripped=""
  while IFS= read -r line; do
    line="${line//$'\r'/}"
    if [[ -n "$prefix" ]]; then
      if [[ "$line" == "$prefix"* ]]; then
        printf '%s' "$line"
        return 0
      fi
    else
      stripped="${line//[[:space:]]/}"
      if [[ -n "$stripped" ]]; then
        printf '%s' "$line"
        return 0
      fi
    fi
  done <<< "$text"
  return 0
}

check_cli() {
  local name="$1"
  shift
  local bin_path=""
  total_checks=$((total_checks + 1))

  if ! bin_path="$(command -v "$name" 2>/dev/null)"; then
    printf '[MISSING] %-10s not found on PATH\n' "$name"
    failed_checks+=("$name (missing)")
    return 0
  fi

  local out=""
  local rc=0
  out="$("$bin_path" "$@" 2>/dev/null)" || rc=$?
  if (( rc != 0 )); then
    printf '[BROKEN]  %-10s failed to execute (exit %d, %s)\n' "$name" "$rc" "$bin_path"
    failed_checks+=("$name (failed to execute)")
    return 0
  fi

  local ver=""
  if [[ "$name" == "az" ]]; then
    ver="$(first_matching_line "$out" "azure-cli")"
  elif [[ "$name" == "shellcheck" ]]; then
    ver="$(first_matching_line "$out" "version:")"
  fi
  if [[ -z "$ver" ]]; then
    ver="$(first_matching_line "$out")"
  fi

  if [[ -n "$ver" ]]; then
    printf '[OK]      %-10s %s (%s)\n' "$name" "$ver" "$bin_path"
  else
    printf '[OK]      %-10s present (%s)\n' "$name" "$bin_path"
  fi
}

check_venv_tool() {
  local name="$1"
  shift
  local tool_bin=""
  total_checks=$((total_checks + 1))

  if [[ -x "$REPO_ROOT/.venv/bin/$name" ]]; then
    tool_bin="$REPO_ROOT/.venv/bin/$name"
  elif tool_bin="$(command -v "$name" 2>/dev/null)"; then
    :
  else
    printf '[MISSING] %-10s not found in .venv/bin/%s or PATH\n' "$name" "$name"
    failed_checks+=("$name (missing)")
    return 0
  fi

  local out=""
  local rc=0
  out="$("$tool_bin" "$@" 2>/dev/null)" || rc=$?
  if (( rc != 0 )); then
    printf '[BROKEN]  %-10s failed to execute (exit %d, %s)\n' "$name" "$rc" "$tool_bin"
    failed_checks+=("$name (failed to execute)")
    return 0
  fi

  local ver=""
  ver="$(first_matching_line "$out")"
  if [[ -n "$ver" ]]; then
    printf '[OK]      %-10s %s (%s)\n' "$name" "$ver" "$tool_bin"
  else
    printf '[OK]      %-10s present (%s)\n' "$name" "$tool_bin"
  fi
}

check_docker() {
  local docker_bin=""
  total_checks=$((total_checks + 1))

  if ! docker_bin="$(command -v docker 2>/dev/null)"; then
    printf '[MISSING] %-10s not found on PATH\n' "docker"
    failed_checks+=("docker (missing)")
    return 0
  fi

  local out=""
  local rc=0
  local ver=""
  out="$("$docker_bin" --version 2>/dev/null)" || rc=$?
  if (( rc == 0 )); then
    ver="$(first_matching_line "$out")"
  fi
  if [[ -z "$ver" ]]; then
    ver="docker CLI unavailable (exit $rc)"
  fi

  if "$docker_bin" info >/dev/null 2>&1; then
    printf '[OK]      %-10s %s - daemon reachable (%s)\n' "docker" "$ver" "$docker_bin"
  else
    printf '[STOPPED] %-10s %s - daemon unreachable (%s)\n' "docker" "$ver" "$docker_bin"
    failed_checks+=("docker (daemon unreachable)")
  fi
}

echo "=== KubeOps Agent Local Toolchain Preflight ==="
echo "Repo root: $REPO_ROOT"
echo

check_cli "python3" --version
check_venv_tool "pytest" --version
check_venv_tool "bandit" --version
check_venv_tool "pip-audit" --version
check_venv_tool "ruff" --version
check_cli "kind" version
check_cli "helm" version --short
check_cli "kubectl" version --client
check_cli "terraform" version
check_cli "az" --version
check_cli "trivy" --version
check_cli "conftest" --version
check_cli "gitleaks" version
check_cli "hadolint" --version
check_cli "shellcheck" --version
check_docker

echo
if (( ${#failed_checks[@]} == 0 )); then
  echo "Preflight PASSED: all ${total_checks} checks succeeded."
  exit 0
fi

echo "Preflight FAILED (${#failed_checks[@]} of ${total_checks} check(s)):"
for item in "${failed_checks[@]}"; do
  echo "  - $item"
done
exit 1
