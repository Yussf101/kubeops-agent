from datetime import UTC, datetime, timedelta
from pathlib import Path

from agent.src.chatops import (
    format_help_comment,
    format_status_comment,
    parse_chatops_command,
)
from agent.src.models import BOT_MARKER, TicketComment, TicketSnapshot
from agent.src.state_db import StateDB


def test_parse_chatops_command_prefers_latest_comment() -> None:
    snap = TicketSnapshot(
        issue_number=10,
        author="yussf101",
        title="/help",
        body="details",
        human_comments=[
            TicketComment(id=1, author="yussf101", text="/status"),
            TicketComment(id=2, author="yussf101", text="/destroy ../bad;rm"),
        ],
    )
    cmd = parse_chatops_command(snap)
    assert cmd is not None
    assert cmd.command == "destroy"
    assert cmd.arg == "../bad;rm"


def test_chatops_formatters_use_english_and_bot_marker() -> None:
    help_msg = format_help_comment(allowed_region="francecentral", default_ttl_hours=2)
    assert BOT_MARKER in help_msg
    assert "francecentral" in help_msg
    assert "default: 2h" in help_msg
    assert "/destroy" in help_msg

    status_msg = format_status_comment(
        finops={"total_tokens": 250, "cache_hit_rate_pct": 80.0, "cache_hits": 4, "checks_total": 5},
        active_deployments=[
            {"namespace": "app-orders", "environment": "prod", "ttl_hours": 2}
        ],
        max_active_apps=3,
        namespace_hourly_usd=0.005,
        llm_cost_usd=0.0001,
        audit_integrity={"valid": True, "total_entries": 7},
    )
    assert BOT_MARKER in status_msg
    assert "1/3 apps" in status_msg
    assert "app-orders" in status_msg
    assert "VERIFIED (7 entries)" in status_msg


def test_state_db_schema_namespace_and_ttl_expiry(tmp_path: Path) -> None:
    db = StateDB(tmp_path / "agent_state.db")
    try:
        db.mark_deployed(
            app_name="orders-api",
            issue_number=1,
            front_url="http://127.0.0.1:8080",
            api_url="http://127.0.0.1:8080",
            environment="prod",
            ttl_hours=2,
        )
        dep = db.get_active_deployment("orders-api")
        assert dep is not None
        assert dep["namespace"] == "app-orders-api"
        assert dep["ttl_hours"] == 2
        assert dep["expires_at"].endswith("Z")
        assert dep["deployed_at"].endswith("Z")

        not_expired_cutoff = (datetime.now(UTC) + timedelta(minutes=30)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        assert db.list_expired_deployments(now_iso=not_expired_cutoff) == []

        expired_cutoff = (datetime.now(UTC) + timedelta(hours=3)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        expired = db.list_expired_deployments(now_iso=expired_cutoff)
        assert len(expired) == 1
        assert expired[0]["app_name"] == "orders-api"
        assert expired[0]["namespace"] == "app-orders-api"

        db.mark_destroyed("orders-api")
        assert db.get_active_deployment("orders-api") is None
        assert db.list_expired_deployments(now_iso=expired_cutoff) == []

        db.record_ticket_check(cache_hit=False)
        db.record_ticket_check(cache_hit=True)
        db.record_llm_usage(1, "abc", prompt_tokens=100, completion_tokens=50)
        summary = db.get_finops_summary()
        assert summary["checks_total"] == 2
        assert summary["cache_hits"] == 1
        assert summary["cache_hit_rate_pct"] == 50.0
        assert summary["total_tokens"] == 150
        assert summary["active_apps"] == 0
    finally:
        db.close()
