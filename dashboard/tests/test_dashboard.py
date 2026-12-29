from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from dashboard.app import (
    AKS_BASE_HOURLY_USD,
    GENESIS_HASH,
    MONTHLY_BUDGET_USD,
    _open_readonly_db,
    _sqlite_readonly_uri,
    compute_entry_hash,
    create_app,
    estimate_llm_cost_usd,
    validate_loopback_host,
    verify_integrity,
)
from dashboard.tests.conftest import write_chained_audit_log

REPO_ROOT = Path(__file__).resolve().parents[2]
DISALLOWED_PLATFORM_TERMS = (
    "Azure DevOps",
    "work_item_id",
    "dev.azure.com",
)


def test_validate_loopback_host() -> None:
    assert validate_loopback_host("127.0.0.1") == "127.0.0.1"
    assert validate_loopback_host("localhost") == "localhost"
    assert validate_loopback_host(" LOCALHOST ") == "localhost"
    any_ipv4 = str(ipaddress.IPv4Address(0))
    for invalid in (any_ipv4, "::", "192.168.1.5", "10.0.0.1", "example.com"):
        with pytest.raises(ValueError, match="loopback"):
            validate_loopback_host(invalid)


def test_readonly_sqlite_uri_and_write_rejection(seeded_paths: tuple[Path, Path]) -> None:
    db_path, _ = seeded_paths
    uri = _sqlite_readonly_uri(db_path)
    assert uri.startswith("file:")
    assert uri.endswith("?mode=ro")

    conn = _open_readonly_db(db_path)
    assert conn is not None
    try:
        count = conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0]
        assert count == 3
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("DELETE FROM tickets")
    finally:
        conn.close()


def test_missing_db_and_missing_audit_fail_closed_without_500(tmp_path: Path) -> None:
    missing_db = tmp_path / "does_not_exist.db"
    missing_audit = tmp_path / "does_not_exist.jsonl"
    app = create_app(db_path=missing_db, audit_path=missing_audit, max_active_apps=3)

    with TestClient(app) as client:
        res = client.get("/api/overview")
        assert res.status_code == 200
        body = res.json()
        assert body["db_available"] is False
        assert not missing_db.exists()
        assert body["quota"] == {
            "active_apps": 0,
            "max_active_apps": 3,
            "utilization_pct": 0.0,
        }
        assert body["finops"]["aks_hourly_usd"] == 0.0
        assert body["finops"]["monthly_budget_usd"] == MONTHLY_BUDGET_USD
        assert body["finops"]["checks_total"] == 0
        assert body["finops"]["total_tokens"] == 0
        assert body["deployments"] == []
        assert body["tickets"] == []
        assert body["audit_integrity"]["valid"] is False
        assert body["audit_integrity"]["total_entries"] == 0
        assert body["audit_integrity"]["error"] == "Audit log file not found"
        assert body["audit_integrity"]["last_hash"] == GENESIS_HASH


def test_empty_existing_audit_file_is_valid(tmp_path: Path) -> None:
    empty_audit = tmp_path / "audit.jsonl"
    empty_audit.write_text("", encoding="utf-8")
    result = verify_integrity(empty_audit)
    assert result == {
        "valid": True,
        "total_entries": 0,
        "error": None,
        "last_hash": GENESIS_HASH,
    }


@pytest.mark.parametrize(
    "method,path",
    [
        ("POST", "/"),
        ("DELETE", "/"),
        ("POST", "/api/overview"),
        ("PUT", "/api/overview"),
        ("PATCH", "/api/overview"),
        ("DELETE", "/api/overview"),
        ("POST", "/api/audit"),
        ("DELETE", "/api/audit"),
        ("POST", "/api/health-probe"),
        ("PUT", "/api/health-probe"),
        ("DELETE", "/api/health-probe"),
    ],
)
def test_get_only_routes_reject_mutations_with_405(
    tmp_path: Path, method: str, path: str
) -> None:
    app = create_app(db_path=tmp_path / "missing.db", audit_path=tmp_path / "missing.jsonl")
    with TestClient(app) as client:
        res = client.request(method, path)
        assert res.status_code == 405


def test_overview_schema_ttl_finops_metadata_and_no_legacy_strings(
    seeded_paths: tuple[Path, Path],
) -> None:
    db_path, audit_path = seeded_paths
    app = create_app(db_path=db_path, audit_path=audit_path, max_active_apps=3)

    with TestClient(app) as client:
        res = client.get("/api/overview")
        assert res.status_code == 200
        raw_text = res.text
        for term in DISALLOWED_PLATFORM_TERMS:
            assert not re.search(rf"\b{re.escape(term)}\b", raw_text, re.IGNORECASE), (
                f"Unexpected legacy term leaked: {term}"
            )

        body = res.json()
        assert body["db_available"] is True
        assert body["quota"] == {
            "active_apps": 2,
            "max_active_apps": 3,
            "utilization_pct": 66.7,
        }

        finops = body["finops"]
        assert finops["aks_hourly_usd"] == AKS_BASE_HOURLY_USD
        assert finops["monthly_budget_usd"] == 5.0
        assert finops["checks_total"] == 10
        assert finops["cache_hits"] == 8
        assert finops["cache_hit_rate_pct"] == 80.0
        assert finops["llm_calls_total"] == 2
        assert finops["prompt_tokens"] == 2000
        assert finops["completion_tokens"] == 600
        assert finops["total_tokens"] == 2600
        assert finops["estimated_llm_usd"] == estimate_llm_cost_usd(2000, 600)

        deps = {d["app_name"]: d for d in body["deployments"]}
        active_dep = deps["billing-api"]
        assert active_dep["namespace"] == "app-billing-api"
        assert active_dep["environment"] == "prod"
        assert active_dep["ttl_hours"] == 2
        assert active_dep["expires_at"] is not None
        assert isinstance(active_dep["remaining_seconds"], int)
        assert active_dep["remaining_seconds"] > 0
        assert active_dep["expired"] is False

        expired_dep = deps["stale-svc"]
        assert expired_dep["namespace"] == "app-stale-svc"
        assert expired_dep["remaining_seconds"] == 0
        assert expired_dep["expired"] is True

        destroyed_dep = deps["old-demo"]
        assert destroyed_dep["status"] == "destroyed"
        assert destroyed_dep["remaining_seconds"] is None
        assert destroyed_dep["expired"] is False

        tickets = body["tickets"]
        assert [t["issue_number"] for t in tickets] == [42, 40, 41]
        assert body["audit_integrity"]["valid"] is True
        assert body["audit_integrity"]["total_entries"] == 2
        assert body["metadata"] == {
            "platform": "KubeOps Agent",
            "read_only": True,
            "bind_scope": "127.0.0.1",
        }
        assert body["generated_at"].endswith("Z")


def test_audit_chain_intact_tampered_and_corrupt_json(
    seeded_paths: tuple[Path, Path],
) -> None:
    db_path, audit_path = seeded_paths
    written = write_chained_audit_log(
        audit_path,
        [
            {"ts": "2026-12-28T10:00:00Z", "event": "agent_started", "issue_number": None},
            {"ts": "2026-12-28T10:01:00Z", "event": "deploy_triggered", "issue_number": 42},
            {"ts": "2026-12-28T10:02:00Z", "event": "healthcheck_ok", "issue_number": 42},
        ],
    )
    direct = verify_integrity(audit_path)
    assert direct["valid"] is True
    assert direct["total_entries"] == 3
    assert direct["last_hash"] == written[-1]["entry_hash"]

    app = create_app(db_path=db_path, audit_path=audit_path)
    with TestClient(app) as client:
        audit_res = client.get("/api/audit?limit=2")
        assert audit_res.status_code == 200
        audit_body = audit_res.json()
        assert audit_body["integrity"]["valid"] is True
        assert audit_body["total_returned"] == 2
        assert [e["event"] for e in audit_body["entries"]] == [
            "healthcheck_ok",
            "deploy_triggered",
        ]

        # Tamper line 2 without recomputing hash
        lines = audit_path.read_text(encoding="utf-8").splitlines()
        tampered = json.loads(lines[1])
        tampered["event"] = "tampered_event"
        lines[1] = json.dumps(tampered)
        audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        overview_res = client.get("/api/overview")
        assert overview_res.status_code == 200
        integrity = overview_res.json()["audit_integrity"]
        assert integrity["valid"] is False
        assert "Line 2" in (integrity["error"] or "")

        # Bad prev_hash
        bad_prev = {
            "ts": "2026-12-28T10:00:00Z",
            "event": "boot",
            "issue_number": None,
            "prev_hash": "f" * 64,
        }
        bad_prev["entry_hash"] = compute_entry_hash(bad_prev)
        audit_path.write_text(json.dumps(bad_prev) + "\n", encoding="utf-8")
        assert "prev_hash mismatch" in (verify_integrity(audit_path)["error"] or "")

        # Corrupt JSON
        audit_path.write_text("{corrupt\n", encoding="utf-8")
        corrupt_res = client.get("/api/audit")
        assert corrupt_res.status_code == 200
        corrupt_body = corrupt_res.json()
        assert corrupt_body["integrity"]["valid"] is False
        assert corrupt_body["entries"][0]["event"] == "corrupt_entry"


def test_health_probe_ignores_ssrf_query_params(seeded_paths: tuple[Path, Path]) -> None:
    db_path, audit_path = seeded_paths
    probed_urls: list[str] = []

    def fake_probe(url: str) -> dict[str, Any]:
        probed_urls.append(url)
        return {"ok": True, "status_code": 200, "latency_ms": 11.4, "error": None}

    app = create_app(db_path=db_path, audit_path=audit_path, probe_fn=fake_probe)
    with TestClient(app) as client:
        res = client.get(
            "/api/health-probe",
            params={
                "url": "http://169.254.169.254/latest/meta-data/",
                "target": "http://127.0.0.1:22/",
            },
        )
        assert res.status_code == 200
        body = res.json()
        assert body["total_active"] == 2
        assert probed_urls == [
            "http://127.0.0.1:8001/health",
            "http://127.0.0.1:8002/health",
        ]
        assert all(item["ok"] is True for item in body["results"])
        assert body["checked_at"].endswith("Z")


def test_security_headers_and_partial_sqlite_schema(tmp_path: Path) -> None:
    partial_db = tmp_path / "partial.db"
    conn = sqlite3.connect(str(partial_db))
    try:
        with conn:
            conn.execute(
                """
                CREATE TABLE deployments (
                    app_name TEXT PRIMARY KEY,
                    issue_number INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    deployed_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "INSERT INTO deployments VALUES ('minimal-app', 7, 'active', '2026-12-28T10:00:00Z')"
            )
    finally:
        conn.close()

    app = create_app(db_path=partial_db, audit_path=tmp_path / "missing.jsonl")
    with TestClient(app) as client:
        res = client.get("/api/overview")
        assert res.status_code == 200
        assert res.headers["x-content-type-options"] == "nosniff"
        assert res.headers["x-frame-options"] == "DENY"
        assert res.headers["referrer-policy"] == "no-referrer"
        assert "content-security-policy" in res.headers
        assert res.headers["cache-control"] == "no-store"

        dep = res.json()["deployments"][0]
        assert dep["namespace"] == "app-minimal-app"
        assert dep["environment"] == "prod"
        assert dep["ttl_hours"] is None
        assert dep["remaining_seconds"] is None
        assert dep["expired"] is False

        # /docs, /redoc, /openapi.json disabled
        assert client.get("/docs").status_code == 404
        assert client.get("/redoc").status_code == 404
        assert client.get("/openapi.json").status_code == 404


def test_static_security_and_index_html_cleanliness(tmp_path: Path) -> None:
    app_source = (REPO_ROOT / "dashboard" / "app.py").read_text(encoding="utf-8")
    assert "load_dotenv" not in app_source
    assert "dotenv" not in app_source
    for term in DISALLOWED_PLATFORM_TERMS:
        assert not re.search(rf"\b{re.escape(term)}\b", app_source, re.IGNORECASE), (
            f"Unexpected legacy term in app.py: {term}"
        )

    app = create_app(db_path=tmp_path / "missing.db", audit_path=tmp_path / "missing.jsonl")
    with TestClient(app) as client:
        res = client.get("/")
        assert res.status_code == 200
        assert "text/html" in res.headers["content-type"]
        assert res.headers["x-content-type-options"] == "nosniff"
        assert res.headers["x-frame-options"] == "DENY"
        assert res.headers["referrer-policy"] == "no-referrer"
        assert "content-security-policy" in res.headers
        html = res.text

        for term in DISALLOWED_PLATFORM_TERMS:
            assert not re.search(rf"\b{re.escape(term)}\b", html, re.IGNORECASE), (
                f"Unexpected legacy term in index.html: {term}"
            )
        for xss_sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
            assert xss_sink not in html, f"Unsafe DOM sink in index.html: {xss_sink}"
        for cdn in ("https://cdn.", "unpkg.com", "fonts.googleapis.com", "cdnjs."):
            assert cdn not in html, f"External CDN reference in index.html: {cdn}"

        assert "KubeOps Agent" in html
        assert "READ-ONLY" in html
        assert "127.0.0.1" in html
        assert "audit-integrity-badge" in html
        assert "/api/overview" in html
        assert "/api/audit" in html
        assert "/api/health-probe" in html
