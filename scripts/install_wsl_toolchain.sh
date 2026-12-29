#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

LOCAL_BIN="$HOME/.local/bin"
AZ_VENV="$HOME/.local/az-venv"
REPO_VENV="$REPO_ROOT/.venv"

export PATH="$LOCAL_BIN:$REPO_VENV/bin:$PATH"

KIND_VERSION="v0.33.0"
KIND_SHA256="aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d"

HELM_VERSION="v4.3.3"
HELM_SHA256="6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656"

KUBECTL_VERSION="v1.38.0"
KUBECTL_SHA256="1926169e7cc6b4db41157ea544fb523ef2bf610602d2685839e5628fea9c6cdd"

TERRAFORM_VERSION="1.17.3"
TERRAFORM_SHA256="c020da3e2b9e6ab1484119034bfe4233aa2b1669fc10e2455edded020ccd0510"

TRIVY_VERSION="0.77.0"
TRIVY_SHA256="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"

CONFTEST_VERSION="0.71.1"
CONFTEST_SHA256="c3f6b2a753bd56e377a1e51a95ae3e057f926f2e9139f7d5b5dfbbaf810f7985"

GITLEAKS_VERSION="8.30.1"
GITLEAKS_SHA256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"

HADOLINT_VERSION="2.17.0"
HADOLINT_SHA256="f6b18723466c74b16396a3d9a7018a7822592978a7246ddb6f4e2de1357706b3"

SHELLCHECK_VERSION="v0.12.0"
SHELLCHECK_SHA256="11b3672390576d2dc9d7172d52d51a90f917100b07e0f840a1a96bcc6bc9294e"

AZ_CLI_VERSION="2.94.1"
PYTEST_VERSION="9.2.0"
PYYAML_VERSION="6.0.5"
HTTPX_VERSION="0.29.0"
BANDIT_VERSION="1.9.4"
PIP_AUDIT_VERSION="2.10.1"
RUFF_VERSION="0.17.8"

TMPDIR_WORK=""
cleanup() {
  if [[ -n "$TMPDIR_WORK" && -d "$TMPDIR_WORK" ]]; then
    rm -rf "$TMPDIR_WORK"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
TMPDIR_WORK="$(mktemp -d)"

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)
    ;;
  *)
    echo "ERROR: Unsupported architecture '$ARCH'. This installer requires x86_64 / amd64." >&2
    exit 1
    ;;
esac

for req in curl tar python3 sha256sum; do
  if ! command -v "$req" >/dev/null 2>&1; then
    echo "ERROR: Required base utility '$req' is missing in WSL2." >&2
    exit 1
  fi
done

mkdir -p "$LOCAL_BIN"

download_file() {
  local url="$1"
  local dest="$2"
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 2 "$url" -o "$dest"
}

verify_sha256() {
  local file="$1"
  local expected_sha256="$2"
  local actual_sha256=""
  actual_sha256="$(sha256sum "$file" | awk '{print $1}')"
  if [[ "$actual_sha256" != "$expected_sha256" ]]; then
    echo "ERROR: SHA-256 verification failed for $file (expected $expected_sha256, got $actual_sha256)." >&2
    exit 1
  fi
}

version_matches() {
  local bin_path="$1"
  local version_regex="$2"
  shift 2

  if [[ ! -x "$bin_path" ]]; then
    return 1
  fi

  local out=""
  out="$("$bin_path" "$@" 2>/dev/null || true)"
  out="${out//$'\r'/}"
  grep -qE "$version_regex" <<< "$out"
}

validate_rel_member() {
  local member="$1"
  if [[ -z "$member" || "$member" == /* || "$member" == *".."* ]]; then
    echo "ERROR: Refusing unsafe archive member path '$member'." >&2
    exit 1
  fi
}

install_direct_binary() {
  local name="$1"
  local target_version="$2"
  local version_regex="$3"
  local url="$4"
  local expected_sha256="$5"
  shift 5

  if version_matches "$LOCAL_BIN/$name" "$version_regex" "$@"; then
    echo "[SKIP] $name $target_version already installed at $LOCAL_BIN/$name"
    return 0
  fi

  echo "[INSTALL] $name $target_version..."
  local tmp_bin="$TMPDIR_WORK/$name"
  download_file "$url" "$tmp_bin"
  verify_sha256 "$tmp_bin" "$expected_sha256"
  install -m 0755 "$tmp_bin" "$LOCAL_BIN/$name"
}

install_targz_binary() {
  local name="$1"
  local target_version="$2"
  local version_regex="$3"
  local url="$4"
  local expected_sha256="$5"
  local inner_rel_path="$6"
  shift 6

  if version_matches "$LOCAL_BIN/$name" "$version_regex" "$@"; then
    echo "[SKIP] $name $target_version already installed at $LOCAL_BIN/$name"
    return 0
  fi

  validate_rel_member "$inner_rel_path"

  echo "[INSTALL] $name $target_version..."
  local archive="$TMPDIR_WORK/${name}.tar.gz"
  local extract_dir="$TMPDIR_WORK/extract_${name}"
  mkdir -p "$extract_dir"
  download_file "$url" "$archive"
  verify_sha256 "$archive" "$expected_sha256"

  local member_meta=""
  if ! member_meta="$(tar -tvzf "$archive" -- "$inner_rel_path" 2>/dev/null)" || [[ -z "$member_meta" ]]; then
    echo "ERROR: Expected member '$inner_rel_path' not found in archive for $name." >&2
    exit 1
  fi
  if [[ "$member_meta" != -* ]]; then
    echo "ERROR: Archive member '$inner_rel_path' for $name is not a regular file." >&2
    exit 1
  fi

  tar -xzf "$archive" -C "$extract_dir" --no-same-owner -- "$inner_rel_path"

  local extracted="$extract_dir/$inner_rel_path"
  if [[ ! -f "$extracted" || -L "$extracted" ]]; then
    echo "ERROR: Extracted binary '$inner_rel_path' for $name is missing or is a symlink." >&2
    exit 1
  fi
  install -m 0755 "$extracted" "$LOCAL_BIN/$name"
}

install_terraform() {
  local target_version="$TERRAFORM_VERSION"
  local escaped_version="${target_version//./\\.}"
  local version_regex="^Terraform v${escaped_version}([[:space:]]|$)"

  if version_matches "$LOCAL_BIN/terraform" "$version_regex" version; then
    echo "[SKIP] terraform v$target_version already installed at $LOCAL_BIN/terraform"
    return 0
  fi

  echo "[INSTALL] terraform v$target_version..."
  local archive="$TMPDIR_WORK/terraform.zip"
  local extract_dir="$TMPDIR_WORK/extract_terraform"
  mkdir -p "$extract_dir"
  download_file "https://releases.hashicorp.com/terraform/${target_version}/terraform_${target_version}_linux_amd64.zip" "$archive"
  verify_sha256 "$archive" "$TERRAFORM_SHA256"

  python3 - "$archive" "$extract_dir" "terraform" <<'PY'
import pathlib
import stat
import sys
import zipfile

archive_path = sys.argv[1]
dest_dir = pathlib.Path(sys.argv[2]).resolve()
member_name = sys.argv[3]

with zipfile.ZipFile(archive_path, "r") as zf:
    try:
        info = zf.getinfo(member_name)
    except KeyError as exc:
        raise SystemExit(f"ERROR: Expected member '{member_name}' not found in zip archive.") from exc
    mode = info.external_attr >> 16
    if stat.S_ISLNK(mode) or (mode != 0 and not stat.S_ISREG(mode)):
        raise SystemExit(f"ERROR: Zip member '{member_name}' is not a regular file.")
    out_path = (dest_dir / member_name).resolve()
    if out_path.parent != dest_dir:
        raise SystemExit(f"ERROR: Unsafe extraction path for '{member_name}'.")
    with zf.open(info, "r") as src, out_path.open("wb") as dst:
        dst.write(src.read())
PY

  local extracted="$extract_dir/terraform"
  if [[ ! -f "$extracted" || -L "$extracted" ]]; then
    echo "ERROR: Expected regular binary 'terraform' not found after extraction." >&2
    exit 1
  fi
  install -m 0755 "$extracted" "$LOCAL_BIN/terraform"
}

install_azure_cli() {
  local escaped_version="${AZ_CLI_VERSION//./\\.}"
  local version_regex="^azure-cli[[:space:]]+${escaped_version}([[:space:]]|$)"

  if version_matches "$AZ_VENV/bin/az" "$version_regex" --version; then
    ln -sfn "$AZ_VENV/bin/az" "$LOCAL_BIN/az"
    echo "[SKIP] azure-cli $AZ_CLI_VERSION already installed at $AZ_VENV"
    return 0
  fi

  echo "[INSTALL] azure-cli $AZ_CLI_VERSION in $AZ_VENV (this may take 1-2 minutes)..."
  if [[ ! -x "$AZ_VENV/bin/python" ]]; then
    python3 -m venv "$AZ_VENV"
  fi
  "$AZ_VENV/bin/pip" install "azure-cli==${AZ_CLI_VERSION}" --quiet
  ln -sfn "$AZ_VENV/bin/az" "$LOCAL_BIN/az"
}

install_repo_venv() {
  if [[ -x "$REPO_VENV/bin/python" ]] && "$REPO_VENV/bin/python" -c "
import importlib.metadata as m
assert m.version('pytest') == '${PYTEST_VERSION}'
assert m.version('PyYAML') == '${PYYAML_VERSION}'
assert m.version('httpx') == '${HTTPX_VERSION}'
assert m.version('bandit') == '${BANDIT_VERSION}'
assert m.version('pip-audit') == '${PIP_AUDIT_VERSION}'
assert m.version('ruff') == '${RUFF_VERSION}'
for pkg in ('fastapi', 'uvicorn', 'psycopg', 'psycopg-pool', 'pydantic'):
    m.version(pkg)
" >/dev/null 2>&1; then
    echo "[SKIP] repo virtualenv already ready at $REPO_VENV (pytest==$PYTEST_VERSION, pyyaml==$PYYAML_VERSION, httpx==$HTTPX_VERSION, bandit==$BANDIT_VERSION, pip-audit==$PIP_AUDIT_VERSION, ruff==$RUFF_VERSION, backend deps)"
    return 0
  fi

  local req_args=()
  local req_file=""
  for req_file in \
    "$REPO_ROOT/app/backend/requirements.txt" \
    "$REPO_ROOT/agent/requirements.txt" \
    "$REPO_ROOT/dashboard/requirements.txt"; do
    if [[ -f "$req_file" ]]; then
      req_args+=(-r "$req_file")
    fi
  done

  echo "[INSTALL] repo virtualenv at $REPO_VENV (pytest==$PYTEST_VERSION, pyyaml==$PYYAML_VERSION, httpx==$HTTPX_VERSION, bandit==$BANDIT_VERSION, pip-audit==$PIP_AUDIT_VERSION, ruff==$RUFF_VERSION, requirements)..."
  if [[ ! -x "$REPO_VENV/bin/python" ]]; then
    python3 -m venv "$REPO_VENV"
  fi
  "$REPO_VENV/bin/pip" install \
    "pytest==${PYTEST_VERSION}" \
    "pyyaml==${PYYAML_VERSION}" \
    "httpx==${HTTPX_VERSION}" \
    "bandit==${BANDIT_VERSION}" \
    "pip-audit==${PIP_AUDIT_VERSION}" \
    "ruff==${RUFF_VERSION}" \
    "${req_args[@]}" \
    --quiet
}

echo "=== KubeOps Agent WSL2 User-Space Toolchain Installer ==="
echo "Repo root: $REPO_ROOT"
echo "Install bin: $LOCAL_BIN"
echo

install_direct_binary \
  "kind" \
  "$KIND_VERSION" \
  "^kind ${KIND_VERSION//./\\.}([[:space:]]|$)" \
  "https://github.com/kubernetes-sigs/kind/releases/download/${KIND_VERSION}/kind-linux-amd64" \
  "$KIND_SHA256" \
  version

install_targz_binary \
  "helm" \
  "$HELM_VERSION" \
  "^${HELM_VERSION//./\\.}(\+|[[:space:]]|$)" \
  "https://get.helm.sh/helm-${HELM_VERSION}-linux-amd64.tar.gz" \
  "$HELM_SHA256" \
  "linux-amd64/helm" \
  version --short

install_direct_binary \
  "kubectl" \
  "$KUBECTL_VERSION" \
  "^Client Version: ${KUBECTL_VERSION//./\\.}([[:space:]]|$)" \
  "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl" \
  "$KUBECTL_SHA256" \
  version --client

install_terraform

install_targz_binary \
  "trivy" \
  "$TRIVY_VERSION" \
  "^Version: ${TRIVY_VERSION//./\\.}([[:space:]]|$)" \
  "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
  "$TRIVY_SHA256" \
  "trivy" \
  --version

install_targz_binary \
  "conftest" \
  "$CONFTEST_VERSION" \
  "^Conftest: ${CONFTEST_VERSION//./\\.}([[:space:]]|$)" \
  "https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST_VERSION}/conftest_${CONFTEST_VERSION}_Linux_x86_64.tar.gz" \
  "$CONFTEST_SHA256" \
  "conftest" \
  --version

install_targz_binary \
  "gitleaks" \
  "$GITLEAKS_VERSION" \
  "^${GITLEAKS_VERSION//./\\.}([[:space:]]|$)" \
  "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
  "$GITLEAKS_SHA256" \
  "gitleaks" \
  version

install_direct_binary \
  "hadolint" \
  "$HADOLINT_VERSION" \
  "^Haskell Dockerfile Linter ${HADOLINT_VERSION//./\\.}([[:space:]]|$)" \
  "https://github.com/hadolint/hadolint/releases/download/v${HADOLINT_VERSION}/hadolint-linux-x86_64" \
  "$HADOLINT_SHA256" \
  --version

SHELLCHECK_NUM="${SHELLCHECK_VERSION#v}"
install_targz_binary \
  "shellcheck" \
  "$SHELLCHECK_VERSION" \
  "^version: ${SHELLCHECK_NUM//./\\.}([[:space:]]|$)" \
  "https://github.com/koalaman/shellcheck/releases/download/${SHELLCHECK_VERSION}/shellcheck-${SHELLCHECK_VERSION}.linux.x86_64.tar.gz" \
  "$SHELLCHECK_SHA256" \
  "shellcheck-${SHELLCHECK_VERSION}/shellcheck" \
  --version

install_azure_cli
install_repo_venv

echo
echo "Toolchain installation complete."
echo "Note: ensure $LOCAL_BIN is on your PATH in interactive shells (e.g., export PATH=\"\$HOME/.local/bin:\$PATH\")."
