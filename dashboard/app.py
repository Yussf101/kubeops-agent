from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, Query, Request
from fastapi.responses import FileResponse, JSONResponse

# AKS Free Tier baseline estimate when active (node compute only, USD/hour).
AKS_BASE_HOURLY_USD = 0.049
MONTHLY_BUDGET_USD = 5.0

# Gemini 2.5 Flash token pricing (USD per 1M tokens).
LLM_INPUT_USD_PER_1M = 0.15
LLM_OUTPUT_USD_PER_1M = 0.60

GENESIS_HASH = "0" * 64
ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})
DEFAULT_DB_PATH = Path("agent/data/agent_state.db")
DEFAULT_AUDIT_PATH = Path("agent/data/audit.jsonl")
DEFAULT_MAX_ACTIVE_APPS = 3
STATIC_DIR = Path(__file__).resolve().parent / "static"

CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'none'"
)


def _utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def validate_loopback_host(host: str) -> str:
    """Ensure the dashboard server binds exclusively to a local loopback interface."""
    normalized = host.strip().lower()
    if normalized not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"Dashboard host must be loopback ({sorted(ALLOWED_LOOPBACK_HOSTS)}), got: {host!r}"
        )
    return normalized


def compute_entry_hash(entry: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hash for an audit log entry excluding entry_hash."""
    payload = {k: v for k, v in entry.items() if k != "entry_hash"}
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_integrity(log_path: Path) -> dict[str, Any]:
    """Verify sequential SHA-256 hash-chain integrity across audit.jsonl (fail-closed)."""
    if not log_path.exists() or not log_path.is_file():
        return {
            "valid": False,
            "total_entries": 0,
            "error": "Audit log file not found",
            "last_hash": GENESIS_HASH,
        }

    expected_prev = GENESIS_HASH
    total_entries = 0

    try:
        with log_path.open("r", encoding="utf-8") as fh:
            for line_num, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError as exc:
                    return {
                        "valid": False,
                        "total_entries": total_entries,
                        "error": f"Line {line_num}: invalid JSON ({exc.msg})",
                        "last_hash": expected_prev,
                    }

                if not isinstance(entry, dict):
                    return {
                        "valid": False,
                        "total_entries": total_entries,
                        "error": f"Line {line_num}: expected JSON object",
                        "last_hash": expected_prev,
                    }

                prev_hash = entry.get("prev_hash")
                if not isinstance(prev_hash, str) or not hmac.compare_digest(
                    prev_hash, expected_prev
                ):
                    return {
                        "valid": False,
                        "total_entries": total_entries,
                        "error": f"Line {line_num}: prev_hash mismatch",
                        "last_hash": expected_prev,
                    }

                recorded_hash = entry.get("entry_hash")
                computed_hash = compute_entry_hash(entry)
                if not isinstance(recorded_hash, str) or not hmac.compare_digest(
                    recorded_hash, computed_hash
                ):
                    return {
                        "valid": False,
                        "total_entries": total_entries,
                        "error": f"Line {line_num}: entry_hash mismatch",
                        "last_hash": expected_prev,
                    }

                expected_prev = recorded_hash
                total_entries += 1
    except OSError as exc:
        return {
            "valid": False,
            "total_entries": total_entries,
            "error": f"Unable to read audit log: {exc}",
            "last_hash": expected_prev,
        }

    return {
        "valid": True,
        "total_entries": total_entries,
        "error": None,
        "last_hash": expected_prev,
    }


def estimate_llm_cost_usd(prompt_tokens: int, completion_tokens: int) -> float:
    cost = (prompt_tokens / 1_000_000) * LLM_INPUT_USD_PER_1M + (
        completion_tokens / 1_000_000
    ) * LLM_OUTPUT_USD_PER_1M
    return round(cost, 6)


def _sqlite_readonly_uri(db_path: Path) -> str:
    """Build a strict SQLite read-only file URI (?mode=ro) safe on POSIX and Windows."""
    return f"{db_path.resolve().as_uri()}?mode=ro"


def _open_readonly_db(db_path: Path) -> sqlite3.Connection | None:
    """Open SQLite strictly in read-only URI mode; return None if the DB file is absent."""
    if not db_path.exists() or not db_path.is_file():
        return None
    conn = sqlite3.connect(_sqlite_readonly_uri(db_path), uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON;")
    return conn


def _table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    if table_name == "tickets":
        rows = conn.execute("PRAGMA table_info(tickets)").fetchall()
    elif table_name == "deployments":
        rows = conn.execute("PRAGMA table_info(deployments)").fetchall()
    elif table_name == "poll_metrics":
        rows = conn.execute("PRAGMA table_info(poll_metrics)").fetchall()
    else:
        return set()
    return {str(row["name"]) for row in rows}


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    normalized = raw.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _enrich_deployment(row: dict[str, Any], now: datetime) -> dict[str, Any]:
    app_name = str(row.get("app_name") or "")
    namespace = str(row.get("namespace") or "").strip() or f"app-{app_name}"
    environment = str(row.get("environment") or "").strip() or "prod"
    raw_ttl = row.get("ttl_hours")
    ttl_hours = int(raw_ttl) if isinstance(raw_ttl, int) and not isinstance(raw_ttl, bool) else None
    expires_at = row.get("expires_at")
    status = str(row.get("status") or "")

    remaining_seconds: int | None = None
    expired = False
    expires_dt = _parse_iso_utc(expires_at) if isinstance(expires_at, str) else None
    if status == "active" and expires_dt is not None:
        delta = int((expires_dt - now).total_seconds())
        remaining_seconds = max(0, delta)
        expired = delta <= 0

    return {
        "app_name": app_name,
        "issue_number": row.get("issue_number"),
        "namespace": namespace,
        "front_url": row.get("front_url"),
        "api_url": row.get("api_url"),
        "environment": environment,
        "ttl_hours": ttl_hours,
        "expires_at": expires_at,
        "remaining_seconds": remaining_seconds,
        "expired": expired,
        "status": status,
        "deployed_at": row.get("deployed_at"),
        "destroyed_at": row.get("destroyed_at"),
    }


def _read_poll_metrics(conn: sqlite3.Connection, tables: set[str]) -> dict[str, int]:
    defaults = {"checks_total": 0, "cache_hits": 0, "llm_calls_total": 0}
    if "poll_metrics" not in tables:
        return defaults
    cols = _table_columns(conn, "poll_metrics")
    if not {"id", "checks_total", "cache_hits", "llm_calls_total"}.issubset(cols):
        return defaults
    row = conn.execute(
        "SELECT checks_total, cache_hits, llm_calls_total FROM poll_metrics WHERE id = 1"
    ).fetchone()
    if row is None:
        return defaults
    return {
        "checks_total": int(row["checks_total"] or 0),
        "cache_hits": int(row["cache_hits"] or 0),
        "llm_calls_total": int(row["llm_calls_total"] or 0),
    }


def _read_tickets(conn: sqlite3.Connection, tables: set[str]) -> tuple[list[dict[str, Any]], int, int]:
    if "tickets" not in tables:
        return [], 0, 0
    cols = _table_columns(conn, "tickets")
    required = {
        "issue_number",
        "last_hash",
        "status",
        "app_name",
        "pipeline_run_id",
        "front_url",
        "api_url",
        "llm_calls",
        "prompt_tokens",
        "completion_tokens",
        "updated_at",
    }
    if required.issubset(cols):
        tok_row = conn.execute(
            """
            SELECT COALESCE(SUM(prompt_tokens), 0) AS prompt_tokens,
                   COALESCE(SUM(completion_tokens), 0) AS completion_tokens
            FROM tickets
            """
        ).fetchone()
        prompt_tokens = int(tok_row["prompt_tokens"]) if tok_row is not None else 0
        completion_tokens = int(tok_row["completion_tokens"]) if tok_row is not None else 0
        rows = conn.execute(
            """
            SELECT issue_number, last_hash, status, app_name, pipeline_run_id,
                   front_url, api_url, llm_calls, prompt_tokens, completion_tokens, updated_at
            FROM tickets
            ORDER BY updated_at DESC
            LIMIT 100
            """
        ).fetchall()
        return [dict(r) for r in rows], prompt_tokens, completion_tokens

    if {"issue_number", "status", "updated_at"}.issubset(cols):
        rows = conn.execute(
            """
            SELECT issue_number, status, updated_at
            FROM tickets
            ORDER BY updated_at DESC
            LIMIT 100
            """
        ).fetchall()
        normalized = [
            {
                "issue_number": r["issue_number"],
                "last_hash": None,
                "status": r["status"],
                "app_name": None,
                "pipeline_run_id": None,
                "front_url": None,
                "api_url": None,
                "llm_calls": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "updated_at": r["updated_at"],
            }
            for r in rows
        ]
        return normalized, 0, 0

    return [], 0, 0


def _read_deployments(
    conn: sqlite3.Connection, tables: set[str], now: datetime
) -> list[dict[str, Any]]:
    if "deployments" not in tables:
        return []
    cols = _table_columns(conn, "deployments")
    full_cols = {
        "app_name",
        "issue_number",
        "namespace",
        "front_url",
        "api_url",
        "environment",
        "ttl_hours",
        "expires_at",
        "status",
        "deployed_at",
        "destroyed_at",
    }
    if full_cols.issubset(cols):
        rows = conn.execute(
            """
            SELECT app_name, issue_number, namespace, front_url, api_url,
                   environment, ttl_hours, expires_at, status, deployed_at, destroyed_at
            FROM deployments
            ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, deployed_at DESC
            """
        ).fetchall()
        return [_enrich_deployment(dict(r), now) for r in rows]

    minimal_cols = {"app_name", "issue_number", "status", "deployed_at"}
    if minimal_cols.issubset(cols):
        rows = conn.execute(
            """
            SELECT app_name, issue_number, status, deployed_at
            FROM deployments
            ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, deployed_at DESC
            """
        ).fetchall()
        return [_enrich_deployment(dict(r), now) for r in rows]

    return []


def _read_state_snapshot(db_path: Path, now: datetime) -> tuple[bool, dict[str, Any]]:
    """Read tickets, deployments, and poll_metrics from SQLite without mutating state."""
    empty_state: dict[str, Any] = {
        "checks_total": 0,
        "cache_hits": 0,
        "llm_calls_total": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "deployments": [],
        "tickets": [],
    }

    conn: sqlite3.Connection | None = None
    try:
        conn = _open_readonly_db(db_path)
        if conn is None:
            return False, empty_state

        tables = {
            str(row["name"])
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        poll = _read_poll_metrics(conn, tables)
        tickets, prompt_tokens, completion_tokens = _read_tickets(conn, tables)
        deployments = _read_deployments(conn, tables, now)

        return True, {
            "checks_total": poll["checks_total"],
            "cache_hits": poll["cache_hits"],
            "llm_calls_total": poll["llm_calls_total"],
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "deployments": deployments,
            "tickets": tickets,
        }
    except sqlite3.Error:
        return False, empty_state
    finally:
        if conn is not None:
            conn.close()


def _read_audit_entries(log_path: Path, limit: int) -> list[dict[str, Any]]:
    """Read the latest N entries from audit.jsonl in reverse chronological order."""
    if not log_path.exists() or not log_path.is_file():
        return []

    parsed: list[dict[str, Any]] = []
    try:
        with log_path.open("r", encoding="utf-8") as fh:
            for line_num, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    if isinstance(entry, dict):
                        parsed.append(entry)
                    else:
                        parsed.append(
                            {
                                "ts": None,
                                "event": "corrupt_entry",
                                "issue_number": None,
                                "entry_hash": None,
                                "line": line_num,
                            }
                        )
                except json.JSONDecodeError:
                    parsed.append(
                        {
                            "ts": None,
                            "event": "corrupt_entry",
                            "issue_number": None,
                            "entry_hash": None,
                            "line": line_num,
                        }
                    )
    except OSError:
        return []

    parsed.reverse()
    return parsed[:limit]


def _default_probe_health(url: str) -> dict[str, Any]:
    """Probe a single recorded /health endpoint with a strict 3-second timeout."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return {
            "ok": False,
            "status_code": None,
            "latency_ms": 0.0,
            "error": "invalid target url",
        }

    started = time.perf_counter()
    try:
        with httpx.Client(timeout=3.0, follow_redirects=False) as client:
            response = client.get(url)
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        is_ok = 200 <= response.status_code < 300
        return {
            "ok": is_ok,
            "status_code": response.status_code,
            "latency_ms": elapsed_ms,
            "error": None if is_ok else f"HTTP {response.status_code}",
        }
    except httpx.HTTPError as exc:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        return {
            "ok": False,
            "status_code": None,
            "latency_ms": elapsed_ms,
            "error": exc.__class__.__name__,
        }


def _resolve_runtime_paths(
    db_path: Path | None,
    audit_path: Path | None,
    max_active_apps: int | None,
) -> tuple[Path, Path, int]:
    resolved_db = (
        Path(db_path)
        if db_path is not None
        else Path(os.getenv("STATE_DB_PATH", str(DEFAULT_DB_PATH)))
    )
    resolved_audit = (
        Path(audit_path)
        if audit_path is not None
        else Path(os.getenv("AUDIT_LOG_PATH", str(DEFAULT_AUDIT_PATH)))
    )
    if max_active_apps is not None:
        resolved_max_apps = max(1, int(max_active_apps))
    else:
        raw_apps = os.getenv("MAX_ACTIVE_APPS", str(DEFAULT_MAX_ACTIVE_APPS))
        try:
            resolved_max_apps = max(1, int(raw_apps))
        except ValueError:
            resolved_max_apps = DEFAULT_MAX_ACTIVE_APPS
    return resolved_db, resolved_audit, resolved_max_apps


def create_app(
    db_path: Path | None = None,
    audit_path: Path | None = None,
    max_active_apps: int | None = None,
    probe_fn: Callable[[str], dict[str, Any]] | None = None,
) -> FastAPI:
    """Create a strictly read-only local Mission Control FastAPI application."""
    state_db_path, audit_log_path, max_apps = _resolve_runtime_paths(
        db_path=db_path,
        audit_path=audit_path,
        max_active_apps=max_active_apps,
    )
    health_probe = probe_fn or _default_probe_health

    api = FastAPI(
        title="KubeOps Agent Mission Control (Read-Only)",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @api.middleware("http")
    async def add_security_headers(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = CSP_POLICY
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @api.get("/")
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html", media_type="text/html; charset=utf-8")

    @api.get("/api/overview")
    def overview() -> JSONResponse:
        now = datetime.now(UTC)
        db_available, snapshot = _read_state_snapshot(state_db_path, now=now)
        deployments: list[dict[str, Any]] = snapshot["deployments"]
        active_apps = sum(1 for d in deployments if d.get("status") == "active")
        utilization_pct = round((active_apps / max_apps) * 100, 1) if max_apps > 0 else 0.0

        checks_total = snapshot["checks_total"]
        cache_hits = snapshot["cache_hits"]
        cache_hit_rate_pct = round((cache_hits / checks_total) * 100, 1) if checks_total else 0.0
        prompt_tokens = snapshot["prompt_tokens"]
        completion_tokens = snapshot["completion_tokens"]
        total_tokens = prompt_tokens + completion_tokens
        aks_hourly_usd = round(AKS_BASE_HOURLY_USD, 3) if active_apps > 0 else 0.0

        payload = {
            "quota": {
                "active_apps": active_apps,
                "max_active_apps": max_apps,
                "utilization_pct": utilization_pct,
            },
            "finops": {
                "aks_hourly_usd": aks_hourly_usd,
                "monthly_budget_usd": MONTHLY_BUDGET_USD,
                "checks_total": checks_total,
                "cache_hits": cache_hits,
                "cache_hit_rate_pct": cache_hit_rate_pct,
                "llm_calls_total": snapshot["llm_calls_total"],
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": total_tokens,
                "estimated_llm_usd": estimate_llm_cost_usd(prompt_tokens, completion_tokens),
            },
            "deployments": deployments,
            "tickets": snapshot["tickets"],
            "audit_integrity": verify_integrity(audit_log_path),
            "db_available": db_available,
            "metadata": {
                "platform": "KubeOps Agent",
                "read_only": True,
                "bind_scope": "127.0.0.1",
            },
            "generated_at": now.isoformat().replace("+00:00", "Z"),
        }
        return JSONResponse(content=payload)

    @api.get("/api/audit")
    def audit_stream(limit: int = Query(default=50, ge=1, le=500)) -> JSONResponse:
        entries = _read_audit_entries(audit_log_path, limit=limit)
        payload = {
            "entries": entries,
            "total_returned": len(entries),
            "limit": limit,
            "integrity": verify_integrity(audit_log_path),
            "generated_at": _utc_now(),
        }
        return JSONResponse(content=payload)

    @api.get("/api/health-probe")
    def probe_active_deployments() -> JSONResponse:
        # Targets come strictly from active deployments stored in read-only SQLite (SSRF-safe).
        now = datetime.now(UTC)
        db_available, snapshot = _read_state_snapshot(state_db_path, now=now)
        active = [d for d in snapshot["deployments"] if d.get("status") == "active"]
        results: list[dict[str, Any]] = []

        for dep in active:
            raw_api_url = str(dep.get("api_url") or "").strip()
            if not raw_api_url:
                results.append(
                    {
                        "app_name": dep["app_name"],
                        "namespace": dep["namespace"],
                        "issue_number": dep["issue_number"],
                        "target_url": None,
                        "ok": False,
                        "status_code": None,
                        "latency_ms": 0.0,
                        "error": "missing api_url",
                    }
                )
                continue

            target_url = f"{raw_api_url.rstrip('/')}/health"
            probe_result = health_probe(target_url)
            results.append(
                {
                    "app_name": dep["app_name"],
                    "namespace": dep["namespace"],
                    "issue_number": dep["issue_number"],
                    "target_url": target_url,
                    "ok": bool(probe_result.get("ok", False)),
                    "status_code": probe_result.get("status_code"),
                    "latency_ms": float(probe_result.get("latency_ms", 0.0)),
                    "error": probe_result.get("error"),
                }
            )

        payload = {
            "db_available": db_available,
            "total_active": len(active),
            "results": results,
            "checked_at": now.isoformat().replace("+00:00", "Z"),
        }
        return JSONResponse(content=payload)

    return api


app = create_app()


if __name__ == "__main__":
    import uvicorn

    bind_host = validate_loopback_host(os.getenv("DASHBOARD_HOST", "127.0.0.1"))
    bind_port = int(os.getenv("DASHBOARD_PORT", "8088"))
    uvicorn.run("dashboard.app:app", host=bind_host, port=bind_port, reload=False)
