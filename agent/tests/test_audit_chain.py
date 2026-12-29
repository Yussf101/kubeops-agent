import json
import os
import stat
from pathlib import Path

from agent.src.audit import (
    GENESIS_HASH,
    MONTHLY_BUDGET_USD,
    AuditLogger,
    estimate_azure_app_cost,
    estimate_llm_cost_usd,
    verify_integrity,
)


def test_verify_integrity_fails_closed_when_file_missing(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.jsonl"
    result = verify_integrity(missing)
    assert result["valid"] is False
    assert result["total_entries"] == 0
    assert result["error"] == "Audit log file not found"
    assert result["last_hash"] == GENESIS_HASH


def test_audit_chain_valid_permissions_and_tamper_detection(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_path)
    e1 = logger.log("ticket_received", issue_number=1, author="yussf101")
    e2 = logger.log("deployment_succeeded", issue_number=1, app_name="demo-app")
    e3 = logger.log("app_destroyed", issue_number=1, app_name="demo-app")

    assert e1["prev_hash"] == GENESIS_HASH
    assert e2["prev_hash"] == e1["entry_hash"]
    assert e3["prev_hash"] == e2["entry_hash"]
    assert e1["ts"].endswith("Z")

    if os.name == "posix":
        assert stat.S_IMODE(log_path.stat().st_mode) == 0o600

    valid = verify_integrity(log_path)
    assert valid["valid"] is True
    assert valid["total_entries"] == 3
    assert valid["last_hash"] == e3["entry_hash"]

    # Tamper a single byte in line 2
    lines = log_path.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[1])
    tampered["app_name"] = "evil-app"
    lines[1] = json.dumps(tampered)
    tampered_path = tmp_path / "tampered.jsonl"
    tampered_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    tampered_res = verify_integrity(tampered_path)
    assert tampered_res["valid"] is False
    assert "entry_hash mismatch" in str(tampered_res["error"])

    # Delete middle line (breaks prev_hash chain)
    deleted_path = tmp_path / "deleted.jsonl"
    orig_lines = log_path.read_text(encoding="utf-8").splitlines()
    deleted_path.write_text(orig_lines[0] + "\n" + orig_lines[2] + "\n", encoding="utf-8")
    deleted_res = verify_integrity(deleted_path)
    assert deleted_res["valid"] is False
    assert "prev_hash mismatch" in str(deleted_res["error"])


def test_finops_cost_estimators() -> None:
    az = estimate_azure_app_cost()
    assert az["monthly_budget_usd"] == MONTHLY_BUDGET_USD
    assert az["node_hourly_usd"] == 0.042
    assert az["acr_hourly_usd"] == 0.007
    assert az["namespace_hourly_usd"] == 0.005

    llm_usd = estimate_llm_cost_usd(prompt_tokens=1_000_000, completion_tokens=1_000_000)
    assert llm_usd == 0.75
