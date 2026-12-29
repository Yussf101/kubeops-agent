import argparse
import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# AKS Free Tier ($0 control plane) + 1-node shared cluster baseline + ACR Basic
AKS_NODE_HOURLY_USD = 0.042
ACR_BASIC_HOURLY_USD = 0.007
NAMESPACE_OVERHEAD_HOURLY_USD = 0.005
MONTHLY_BUDGET_USD = 5.0

# Gemini 2.5 Flash token pricing (USD per 1M tokens)
LLM_INPUT_USD_PER_1M = 0.15
LLM_OUTPUT_USD_PER_1M = 0.60

GENESIS_HASH = "0" * 64


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def estimate_llm_cost_usd(prompt_tokens: int, completion_tokens: int) -> float:
    cost = (prompt_tokens / 1_000_000) * LLM_INPUT_USD_PER_1M + (
        completion_tokens / 1_000_000
    ) * LLM_OUTPUT_USD_PER_1M
    return round(cost, 6)


def estimate_azure_app_cost() -> dict[str, float]:
    cluster_baseline_hourly = round(AKS_NODE_HOURLY_USD + ACR_BASIC_HOURLY_USD, 4)
    return {
        "node_hourly_usd": AKS_NODE_HOURLY_USD,
        "acr_hourly_usd": ACR_BASIC_HOURLY_USD,
        "namespace_hourly_usd": NAMESPACE_OVERHEAD_HOURLY_USD,
        "cluster_baseline_hourly_usd": cluster_baseline_hourly,
        "cluster_baseline_monthly_usd": round(cluster_baseline_hourly * 730, 2),
        "hourly_usd": NAMESPACE_OVERHEAD_HOURLY_USD,
        "monthly_usd": round(NAMESPACE_OVERHEAD_HOURLY_USD * 730, 2),
        "monthly_budget_usd": MONTHLY_BUDGET_USD,
    }


def compute_entry_hash(entry: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest of an audit entry excluding entry_hash."""
    payload = {key: value for key, value in entry.items() if key != "entry_hash"}
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _enforce_restrictive_permissions(path: Path) -> None:
    """Apply owner-only 0600 permissions where supported by the host filesystem."""
    try:
        os.chmod(path, 0o600)
    except (OSError, NotImplementedError):
        return


class AuditLogger:
    def __init__(self, log_path: Path) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._last_hash = self._load_last_hash()
        if self.log_path.exists():
            _enforce_restrictive_permissions(self.log_path)

    def _load_last_hash(self) -> str:
        if not self.log_path.exists():
            return GENESIS_HASH

        last_non_empty: str | None = None
        with self.log_path.open("r", encoding="utf-8") as fh:
            for raw_line in fh:
                stripped = raw_line.strip()
                if stripped:
                    last_non_empty = stripped

        if last_non_empty is None:
            return GENESIS_HASH

        try:
            last_entry = json.loads(last_non_empty)
        except json.JSONDecodeError:
            return GENESIS_HASH

        if isinstance(last_entry, dict):
            entry_hash = last_entry.get("entry_hash")
            if isinstance(entry_hash, str) and entry_hash:
                return entry_hash

        return GENESIS_HASH

    def log(self, event: str, issue_number: int | None = None, **fields: Any) -> dict[str, Any]:
        """Append a hash-chained audit entry to the JSONL log and return it."""
        entry: dict[str, Any] = {
            "ts": _utc_now_iso(),
            "event": event,
            "issue_number": issue_number,
            "prev_hash": self._last_hash,
        }
        entry.update(fields)
        entry["prev_hash"] = self._last_hash
        entry.pop("entry_hash", None)
        entry["entry_hash"] = compute_entry_hash(entry)

        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            fh.flush()

        _enforce_restrictive_permissions(self.log_path)
        self._last_hash = entry["entry_hash"]
        return entry


def verify_integrity(log_path: Path) -> dict[str, Any]:
    """Validate SHA-256 hash-chain continuity and fail closed if the file is missing."""
    path = Path(log_path)
    if not path.exists():
        return {
            "valid": False,
            "total_entries": 0,
            "error": "Audit log file not found",
            "last_hash": GENESIS_HASH,
        }

    expected_prev = GENESIS_HASH
    count = 0

    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            if not raw_line.strip():
                continue

            try:
                entry = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                return {
                    "valid": False,
                    "total_entries": count,
                    "error": f"Line {line_no}: invalid JSON ({exc.msg})",
                    "last_hash": expected_prev,
                }

            if not isinstance(entry, dict):
                return {
                    "valid": False,
                    "total_entries": count,
                    "error": f"Line {line_no}: entry must be a JSON object",
                    "last_hash": expected_prev,
                }

            prev_hash = entry.get("prev_hash")
            entry_hash = entry.get("entry_hash")
            if not isinstance(prev_hash, str) or not isinstance(entry_hash, str):
                return {
                    "valid": False,
                    "total_entries": count,
                    "error": f"Line {line_no}: missing or non-string prev_hash/entry_hash",
                    "last_hash": expected_prev,
                }

            if prev_hash != expected_prev:
                return {
                    "valid": False,
                    "total_entries": count,
                    "error": (
                        f"Line {line_no}: prev_hash mismatch "
                        f"(expected {expected_prev}, got {prev_hash})"
                    ),
                    "last_hash": expected_prev,
                }

            computed_hash = compute_entry_hash(entry)
            if computed_hash != entry_hash:
                return {
                    "valid": False,
                    "total_entries": count,
                    "error": (
                        f"Line {line_no}: entry_hash mismatch "
                        f"(expected {computed_hash}, got {entry_hash})"
                    ),
                    "last_hash": expected_prev,
                }

            expected_prev = entry_hash
            count += 1

    return {
        "valid": True,
        "total_entries": count,
        "error": None,
        "last_hash": expected_prev,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify hash-chained audit log integrity.")
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify SHA-256 hash chain integrity of the audit JSONL file.",
    )
    parser.add_argument(
        "--log-path",
        default=os.getenv("AUDIT_LOG_PATH", "agent/data/audit.jsonl"),
        help="Path to the audit JSONL file (default: AUDIT_LOG_PATH or agent/data/audit.jsonl).",
    )
    args = parser.parse_args(argv)

    if not args.verify:
        parser.print_help()
        return 2

    result = verify_integrity(Path(args.log_path))
    print(json.dumps(result, indent=2))
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
