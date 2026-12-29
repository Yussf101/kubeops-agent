from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

# Ensure `import dashboard` resolves even when invoked via plain `pytest`.
_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

GENESIS_HASH = "0" * 64


def compute_test_entry_hash(entry: dict[str, Any]) -> str:
    payload = {k: v for k, v in entry.items() if k != "entry_hash"}
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def write_chained_audit_log(log_path: Path, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    prev_hash = GENESIS_HASH
    written: list[dict[str, Any]] = []
    with log_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            entry = dict(ev)
            entry["prev_hash"] = prev_hash
            entry["entry_hash"] = compute_test_entry_hash(entry)
            prev_hash = entry["entry_hash"]
            written.append(entry)
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return written


def seed_agent_state_db(db_path: Path) -> None:
    """Create and populate SQLite using the exact locked agent state schema."""
    now = datetime.now(UTC)
    active_expires_at = (now + timedelta(hours=2)).isoformat().replace("+00:00", "Z")
    expired_at = (now - timedelta(minutes=15)).isoformat().replace("+00:00", "Z")
    deployed_recent = (now - timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
    deployed_older = (now - timedelta(hours=3)).isoformat().replace("+00:00", "Z")
    destroyed_at = (now - timedelta(hours=1)).isoformat().replace("+00:00", "Z")

    conn = sqlite3.connect(str(db_path))
    try:
        with conn:
            conn.executescript(
                """
                CREATE TABLE tickets (
                    issue_number INTEGER PRIMARY KEY,
                    last_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    app_name TEXT,
                    pipeline_run_id INTEGER,
                    front_url TEXT,
                    api_url TEXT,
                    llm_calls INTEGER NOT NULL DEFAULT 0,
                    prompt_tokens INTEGER NOT NULL DEFAULT 0,
                    completion_tokens INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE deployments (
                    app_name TEXT PRIMARY KEY,
                    issue_number INTEGER NOT NULL,
                    namespace TEXT NOT NULL,
                    front_url TEXT,
                    api_url TEXT,
                    environment TEXT NOT NULL DEFAULT 'prod',
                    ttl_hours INTEGER,
                    expires_at TEXT,
                    status TEXT NOT NULL,
                    deployed_at TEXT NOT NULL,
                    destroyed_at TEXT
                );
                CREATE TABLE poll_metrics (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    checks_total INTEGER NOT NULL DEFAULT 0,
                    cache_hits INTEGER NOT NULL DEFAULT 0,
                    llm_calls_total INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            conn.execute(
                "INSERT INTO poll_metrics (id, checks_total, cache_hits, llm_calls_total) VALUES (1, 10, 8, 2)"
            )
            conn.executemany(
                """
                INSERT INTO tickets (
                    issue_number, last_hash, status, app_name, pipeline_run_id,
                    front_url, api_url, llm_calls, prompt_tokens, completion_tokens, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        42,
                        "hash-42",
                        "deployed",
                        "billing-api",
                        901,
                        "http://127.0.0.1:8081",
                        "http://127.0.0.1:8001",
                        1,
                        1500,
                        500,
                        deployed_recent,
                    ),
                    (
                        41,
                        "hash-41",
                        "deployed",
                        "stale-svc",
                        900,
                        "http://127.0.0.1:8082",
                        "http://127.0.0.1:8002",
                        1,
                        500,
                        100,
                        deployed_older,
                    ),
                    (
                        40,
                        "hash-40",
                        "destroyed",
                        "old-demo",
                        899,
                        "http://127.0.0.1:8083",
                        "http://127.0.0.1:8003",
                        0,
                        0,
                        0,
                        destroyed_at,
                    ),
                ],
            )
            conn.executemany(
                """
                INSERT INTO deployments (
                    app_name, issue_number, namespace, front_url, api_url,
                    environment, ttl_hours, expires_at, status, deployed_at, destroyed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        "billing-api",
                        42,
                        "app-billing-api",
                        "http://127.0.0.1:8081",
                        "http://127.0.0.1:8001",
                        "prod",
                        2,
                        active_expires_at,
                        "active",
                        deployed_recent,
                        None,
                    ),
                    (
                        "stale-svc",
                        41,
                        "app-stale-svc",
                        "http://127.0.0.1:8082",
                        "http://127.0.0.1:8002",
                        "staging",
                        1,
                        expired_at,
                        "active",
                        deployed_older,
                        None,
                    ),
                    (
                        "old-demo",
                        40,
                        "app-old-demo",
                        "http://127.0.0.1:8083",
                        "http://127.0.0.1:8003",
                        "dev",
                        2,
                        None,
                        "destroyed",
                        deployed_older,
                        destroyed_at,
                    ),
                ],
            )
    finally:
        conn.close()


@pytest.fixture
def seeded_paths(tmp_path: Path) -> tuple[Path, Path]:
    db_path = tmp_path / "agent_state.db"
    audit_path = tmp_path / "audit.jsonl"
    seed_agent_state_db(db_path)
    write_chained_audit_log(
        audit_path,
        [
            {"ts": "2026-12-28T10:00:00Z", "event": "agent_started", "issue_number": None},
            {"ts": "2026-12-28T10:01:00Z", "event": "deploy_succeeded", "issue_number": 42},
        ],
    )
    return db_path, audit_path
