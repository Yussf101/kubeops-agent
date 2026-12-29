#!/usr/bin/env bash
set -euo pipefail

ORIG_PWD="$PWD"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

PATTERNS_FILE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --patterns-file)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "ERROR: --patterns-file requires a non-empty file path." >&2
        exit 2
      fi
      PATTERNS_FILE="$2"
      shift 2
      ;;
    --patterns-file=*)
      PATTERNS_FILE="${1#*=}"
      if [[ -z "$PATTERNS_FILE" ]]; then
        echo "ERROR: --patterns-file requires a non-empty file path." >&2
        exit 2
      fi
      shift
      ;;
    *)
      echo "ERROR: unknown argument: $1 (supported: --patterns-file <path>)" >&2
      exit 2
      ;;
  esac
done

if [[ -z "$PATTERNS_FILE" && -n "${AUDIT_FORBIDDEN_PATTERNS_FILE:-}" ]]; then
  PATTERNS_FILE="$AUDIT_FORBIDDEN_PATTERNS_FILE"
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: required command 'python3' not found on PATH." >&2
  exit 1
fi

python3 - "$PATTERNS_FILE" "$ORIG_PWD" <<'PY'
from __future__ import annotations

import pathlib
import re
import subprocess
import sys
from urllib.parse import unquote

SELF_PATH = "scripts/audit_debrand.sh"
MIGRATION_EXCLUDED_PATHS = {
    SELF_PATH,
    "app/backend/tests/test_debrand.py",
    "dashboard/tests/test_dashboard.py",
}
FALLBACK_EXCLUDED_DIRS = {
    ".git",
    ".venv",
    ".terraform",
    ".pytest_cache",
    ".ruff_cache",
    "__pycache__",
}
HYGIENE_TOP_DIRS = {"docs", "infra", "charts", ".github", "policies"}
ALLOWED_EMAIL_DOMAINS = {
    "example.com",
    "example.org",
    "example.net",
    "test.local",
    "users.noreply.github.com",
}
ZERO_UUID = "00000000-0000-0000-0000-000000000000"

MIGRATION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("dev.azure.com/", re.compile(r"dev\.azure\.com/", re.IGNORECASE)),
    ("ADO_PAT", re.compile(r"\bADO_PAT\b", re.IGNORECASE)),
    ("ADO_ORG_URL", re.compile(r"\bADO_ORG_URL\b", re.IGNORECASE)),
    ("ADO_PROJECT", re.compile(r"\bADO_PROJECT\b", re.IGNORECASE)),
    ("work_item_id", re.compile(r"\bwork_item_id\b", re.IGNORECASE)),
    ("azure-pipelines.yml", re.compile(r"azure-pipelines\.yml", re.IGNORECASE)),
]

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
INLINE_CODE_RE = re.compile(r"(`+)(?:(?!\1).)+\1")
MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")


def resolve_patterns_path(patterns_file_raw: str, orig_pwd_raw: str) -> pathlib.Path | None:
    if not patterns_file_raw:
        return None
    patterns_path = pathlib.Path(patterns_file_raw)
    if not patterns_path.is_absolute():
        patterns_path = pathlib.Path(orig_pwd_raw) / patterns_path
    return patterns_path.resolve()


def load_custom_patterns(
    patterns_path: pathlib.Path | None,
    patterns_file_raw: str,
) -> list[tuple[str, re.Pattern[str]]]:
    if patterns_path is None:
        return []
    if not patterns_path.is_file():
        print(f"ERROR: patterns file not found: {patterns_file_raw}", file=sys.stderr)
        raise SystemExit(2)

    try:
        raw_lines = patterns_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        print(f"ERROR: unable to read patterns file '{patterns_file_raw}': {exc}", file=sys.stderr)
        raise SystemExit(2) from exc

    compiled: list[tuple[str, re.Pattern[str]]] = []
    for line_no, raw in enumerate(raw_lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            compiled.append((stripped, re.compile(stripped, re.IGNORECASE)))
        except re.error as exc:
            print(
                f"ERROR: invalid regex in '{patterns_file_raw}' line {line_no} "
                f"({stripped!r}): {exc}",
                file=sys.stderr,
            )
            raise SystemExit(2) from exc

    if not compiled:
        print(
            f"ERROR: patterns file '{patterns_file_raw}' contains no active regex patterns.",
            file=sys.stderr,
        )
        raise SystemExit(2)

    return compiled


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
            paths = {
                pathlib.Path(entry.decode("utf-8", errors="surrogateescape"))
                for entry in listed.stdout.split(b"\0")
                if entry
            }
            return sorted(paths)

    candidates: list[pathlib.Path] = []
    for path in sorted(pathlib.Path(".").rglob("*")):
        if any(part in FALLBACK_EXCLUDED_DIRS for part in path.parts):
            continue
        candidates.append(path)
    return candidates


def is_hygiene_target(path: pathlib.Path, rel_posix: str) -> bool:
    if path.name == ".terraform.lock.hcl":
        return False
    if rel_posix in {"README.md", "docker-compose.yml", "dashboard/app.py"}:
        return True
    if path.parts and path.parts[0] in HYGIENE_TOP_DIRS:
        return True
    if rel_posix.startswith(("agent/src/", "app/backend/app/", "app/frontend/", "dashboard/static/")):
        return True
    if rel_posix.startswith("scripts/") and not rel_posix.startswith("scripts/tests/"):
        return True
    return path.name.endswith(".example")


def is_allowed_email(email: str, domain: str, line: str, start: int) -> bool:
    dom = domain.lower()
    if dom in ALLOWED_EMAIL_DOMAINS or dom.endswith(".users.noreply.github.com"):
        return True
    if start > 0 and line[start - 1] == "<" and email.upper().startswith("YOUR_"):
        return True
    return False


def check_markdown_links(
    path: pathlib.Path,
    rel_posix: str,
    lines: list[str],
    repo_root: pathlib.Path,
) -> list[str]:
    issues: list[str] = []
    fence_char = ""
    fence_len = 0

    for line_no, raw_line in enumerate(lines, start=1):
        fence_match = FENCE_RE.match(raw_line)
        if fence_match:
            marker = fence_match.group(1)
            trailing = fence_match.group(2)
            if not fence_char:
                fence_char = marker[0]
                fence_len = len(marker)
                continue
            if marker[0] == fence_char and len(marker) >= fence_len and not trailing.strip():
                fence_char = ""
                fence_len = 0
                continue
        if fence_char:
            continue

        cleaned = INLINE_CODE_RE.sub("", raw_line)
        for match in MD_LINK_RE.finditer(cleaned):
            raw_target = match.group(1).strip()
            if not raw_target:
                continue
            if raw_target.startswith("<"):
                close_idx = raw_target.find(">")
                target = (raw_target[1:close_idx] if close_idx != -1 else raw_target[1:]).strip()
            else:
                target = raw_target.split(None, 1)[0]

            if not target:
                continue

            lower_target = target.lower()
            if lower_target.startswith(("http://", "https://", "mailto:", "tel:", "#")):
                continue

            target = target.split("#", 1)[0].split("?", 1)[0]
            if not target:
                continue

            decoded = unquote(target)
            if decoded.startswith("/"):
                resolved = (repo_root / decoded.lstrip("/")).resolve()
            else:
                resolved = (path.parent / decoded).resolve()

            try:
                resolved.relative_to(repo_root)
            except ValueError:
                issues.append(
                    f"{rel_posix}:{line_no}: markdown link escapes repository root '{raw_target}'"
                )
                continue

            if not resolved.exists():
                issues.append(
                    f"{rel_posix}:{line_no}: broken relative markdown link '{raw_target}'"
                )

    return issues


def main() -> int:
    patterns_file_raw = sys.argv[1] if len(sys.argv) > 1 else ""
    orig_pwd_raw = sys.argv[2] if len(sys.argv) > 2 else "."
    repo_root = pathlib.Path(".").resolve()
    patterns_path = resolve_patterns_path(patterns_file_raw, orig_pwd_raw)
    custom_patterns = load_custom_patterns(patterns_path, patterns_file_raw)
    findings: list[str] = []

    for path in iter_candidate_files():
        if not path.is_file():
            continue
        if patterns_path is not None and path.resolve() == patterns_path:
            continue
        rel_posix = path.as_posix()
        try:
            content = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue

        lines = content.splitlines()

        if custom_patterns and rel_posix != SELF_PATH:
            for line_no, line in enumerate(lines, start=1):
                for label, regex in custom_patterns:
                    if regex.search(line):
                        findings.append(
                            f"{rel_posix}:{line_no}: forbidden pattern match ({label})"
                        )

        if rel_posix not in MIGRATION_EXCLUDED_PATHS:
            for line_no, line in enumerate(lines, start=1):
                for label, regex in MIGRATION_PATTERNS:
                    if regex.search(line):
                        findings.append(
                            f"{rel_posix}:{line_no}: migration leftover ({label})"
                        )

        if is_hygiene_target(path, rel_posix):
            for line_no, line in enumerate(lines, start=1):
                for email_match in EMAIL_RE.finditer(line):
                    email = email_match.group(0)
                    domain = email_match.group(1)
                    if not is_allowed_email(email, domain, line, email_match.start()):
                        findings.append(
                            f"{rel_posix}:{line_no}: unredacted email address ({email})"
                        )
                for uuid_match in UUID_RE.finditer(line):
                    uid = uuid_match.group(0).lower()
                    if uid != ZERO_UUID:
                        findings.append(
                            f"{rel_posix}:{line_no}: non-zero UUID detected ({uid})"
                        )

        is_markdown_doc = rel_posix == "README.md" or (
            len(path.parts) >= 2 and path.parts[0] == "docs" and path.suffix.lower() == ".md"
        )
        if is_markdown_doc:
            findings.extend(check_markdown_links(path, rel_posix, lines, repo_root))

    if findings:
        for item in findings:
            print(item, file=sys.stderr)
        return 1

    print("DEBRAND_AND_HYGIENE_AUDIT_PASSED")
    return 0


raise SystemExit(main())
PY
