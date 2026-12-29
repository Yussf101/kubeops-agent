#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

export PATH="$HOME/.local/bin:$REPO_ROOT/.venv/bin:$PATH"

OFFLINE=false
for arg in "$@"; do
  case "$arg" in
    --offline)
      OFFLINE=true
      ;;
    *)
      echo "ERROR: unknown argument: $arg (supported: --offline)" >&2
      exit 2
      ;;
  esac
done

if [[ "$OFFLINE" == "true" && "${CI:-false}" == "true" ]]; then
  echo "ERROR: --offline is not allowed when CI=true." >&2
  exit 1
fi

require_cmd() {
  local cmd="$1"
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command '$cmd' not found on PATH." >&2
    exit 1
  fi
}

echo "=== [1/10] Gitleaks secret scan ==="
require_cmd gitleaks
gitleaks dir . --no-banner --redact --config .gitleaks.toml

echo "=== [2/10] Sensitive-file & hardcoded-secret pattern check ==="
require_cmd python3
python3 - <<'PY'
import pathlib
import re
import subprocess
import sys

root = pathlib.Path(".")
excluded_dirs = {
    ".git",
    ".venv",
    ".terraform",
    ".pytest_cache",
    ".ruff_cache",
    "__pycache__",
}
excluded_prefixes = (
    pathlib.Path("agent/data"),
    pathlib.Path("policies/tests"),
)
excluded_files = {
    pathlib.Path("scripts/security_gate.sh"),
    pathlib.Path(".gitleaks.toml"),
}

forbidden_name_patterns = [
    re.compile(r"^\.env$"),
    re.compile(r"^\.env\..+$"),
    re.compile(r"\.tfstate(\..+)?$"),
    re.compile(r"\.pem$"),
    re.compile(r"\.key$"),
    re.compile(r"^backend\.hcl$"),
    re.compile(r"\.tfvars$"),
]

secret_patterns = [
    ("PEM private key", re.compile(r"-----BEGIN ([A-Z0-9]+ )?PRIVATE KEY-----")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
]

def iter_candidate_files() -> list[pathlib.Path]:
    in_git = subprocess.run(
        ["git", "rev-parse", "--is-inside-work-tree"],
        capture_output=True,
        text=True,
        check=False,
    )
    if in_git.returncode == 0 and in_git.stdout.strip() == "true":
        listed = subprocess.run(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
            capture_output=True,
            check=False,
        )
        if listed.returncode == 0:
            return sorted(
                pathlib.Path(entry.decode("utf-8", errors="surrogateescape"))
                for entry in listed.stdout.split(b"\0")
                if entry
            )
    return sorted(root.rglob("*"))

findings = []

for path in iter_candidate_files():
    if any(part in excluded_dirs for part in path.parts):
        continue
    if any(path == prefix or prefix in path.parents for prefix in excluded_prefixes):
        continue
    if not path.is_file():
        continue

    name = path.name
    if name not in {".env.example"} and not name.endswith(".tfvars.example"):
        if any(p.search(name) for p in forbidden_name_patterns):
            findings.append(f"FORBIDDEN_FILE: {path.as_posix()}")

    if path in excluded_files:
        continue

    try:
        content = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        continue

    for label, pattern in secret_patterns:
        if pattern.search(content):
            findings.append(f"SECRET_PATTERN ({label}): {path.as_posix()}")

if findings:
    for item in findings:
        print(item, file=sys.stderr)
    sys.exit(1)

print("Sensitive-file and secret-pattern check passed.")
PY

bash scripts/audit_debrand.sh

echo "=== [3/10] Check for *.auto.tfvars silent overrides ==="
auto_tfvars="$(find . -path './.git' -prune -o -path './.venv' -prune -o -path './.terraform' -prune -o -type f -name '*.auto.tfvars' -print)"
if [[ -n "$auto_tfvars" ]]; then
  echo "ERROR: forbidden *.auto.tfvars file(s) found:" >&2
  echo "$auto_tfvars" >&2
  exit 1
fi
echo "No *.auto.tfvars files found."

echo "=== [4/10] Python SCA (pip-audit) ==="
if [[ "$OFFLINE" == "true" ]]; then
  echo "WARNING: --offline passed (non-CI); skipping pip-audit."
else
  require_cmd pip-audit
  for req in app/backend/requirements.txt agent/requirements.txt dashboard/requirements.txt; do
    if [[ -f "$req" ]]; then
      echo "Auditing $req"
      pip-audit -r "$req"
    fi
  done
fi

echo "=== [5/10] Python SAST (bandit -ll) ==="
require_cmd bandit
bandit_targets=()
for dir in app/backend/app agent/src dashboard; do
  if [[ -d "$dir" ]]; then
    bandit_targets+=("$dir")
  fi
done
if [[ -f "scripts/reap_expired_namespaces.py" ]]; then
  bandit_targets+=("scripts/reap_expired_namespaces.py")
fi
if (( ${#bandit_targets[@]} > 0 )); then
  bandit -r "${bandit_targets[@]}" -ll -q
  echo "Bandit passed on: ${bandit_targets[*]}"
fi

echo "=== [6/10] Python lint (ruff) ==="
require_cmd ruff
ruff_dirs=()
for dir in app/backend charts/tests agent dashboard scripts; do
  if [[ -d "$dir" ]]; then
    ruff_dirs+=("$dir")
  fi
done
if (( ${#ruff_dirs[@]} > 0 )); then
  ruff check --no-cache "${ruff_dirs[@]}"
fi

echo "=== [7/10] Dockerfile lint (hadolint) ==="
dockerfiles=("app/backend/Dockerfile" "app/frontend/Dockerfile")
use_docker_hadolint=false
if [[ "$OFFLINE" == "true" ]] && command -v hadolint >/dev/null 2>&1; then
  use_docker_hadolint=false
elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  use_docker_hadolint=true
elif ! command -v hadolint >/dev/null 2>&1; then
  echo "ERROR: neither reachable Docker daemon (for hadolint container) nor local hadolint binary is available." >&2
  exit 1
fi
for df in "${dockerfiles[@]}"; do
  if [[ "$use_docker_hadolint" == "true" ]]; then
    docker run --rm --entrypoint hadolint -i hadolint/hadolint:v2.14.0-alpine - < "$df"
  else
    hadolint "$df"
  fi
done
echo "Hadolint passed on: ${dockerfiles[*]}"

echo "=== [8/10] Shell lint (shellcheck) ==="
require_cmd shellcheck
shopt -s nullglob
sh_files=(scripts/*.sh)
shopt -u nullglob
if (( ${#sh_files[@]} == 0 )); then
  echo "ERROR: no scripts/*.sh files found to lint." >&2
  exit 1
fi
shellcheck "${sh_files[@]}"
echo "Shellcheck passed on: ${sh_files[*]}"

echo "=== [9/10] Unit tests (pytest) ==="
require_cmd pytest
test_dirs=()
for dir in app/backend/tests charts/tests agent/tests dashboard/tests scripts/tests; do
  if [[ -d "$dir" ]]; then
    test_dirs+=("$dir")
  fi
done
if (( ${#test_dirs[@]} > 0 )); then
  pytest "${test_dirs[@]}"
fi

echo "=== [10/10] Helm, OPA/Conftest & Trivy config ==="
require_cmd helm
require_cmd conftest
require_cmd trivy

helm lint charts/inventory-app \
  --set expiresAt=2026-12-31T23:59:59Z \
  --set postgres.password=test-only-db-pass-123
conftest verify --policy policies
helm template ci-check charts/inventory-app \
  --set appName=ci-check \
  --set team=platform \
  --set environment=prod \
  --set expiresAt=2026-12-31T23:59:59Z \
  --set postgres.password=test-only-db-pass-123 \
  | conftest test - --policy policies/kubernetes.rego
trivy config charts/inventory-app \
  --helm-set appName=ci-check \
  --helm-set team=platform \
  --helm-set environment=prod \
  --helm-set expiresAt=2026-12-31T23:59:59Z \
  --helm-set postgres.password=test-only-db-pass-123 \
  --severity HIGH,CRITICAL \
  --exit-code 1

for tf_dir in infra/bootstrap infra/aks; do
  if [[ -d "$tf_dir" ]]; then
    require_cmd terraform
    echo "Checking Terraform directory: $tf_dir"
    terraform fmt -check -recursive "$tf_dir"
    conftest test --combine --parser hcl2 --policy policies/terraform.rego "$tf_dir"
    if [[ "$tf_dir" == "infra/aks" && -f "policies/terraform_aks.rego" ]]; then
      conftest test --combine --parser hcl2 --policy policies/terraform_aks.rego --namespace terraform_aks "$tf_dir"
    fi
    trivy config "$tf_dir" --severity HIGH,CRITICAL --exit-code 1
  fi
done

echo "SECURITY_GATE_PASSED"
