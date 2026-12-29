import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from agent.src.audit import AuditLogger
from agent.src.config import AgentSettings
from agent.src.main import TicketOrchestrator
from agent.src.models import (
    DeployOutput,
    LLMCallMetrics,
    LLMExtraction,
    TicketComment,
    TicketSnapshot,
)
from agent.src.pipeline_runner import PipelineExecutionError
from agent.src.state_db import StateDB


class FakeTracker:
    def __init__(self, snapshots: dict[int, TicketSnapshot], ignored_issues: list[tuple[int, str]] | None = None) -> None:
        self.snapshots = snapshots
        self.ignored_issues = list(ignored_issues or [])
        self.comments: list[tuple[int, str]] = []
        self.labels: list[tuple[int, str]] = []
        self._next_cid = 500

    def pop_ignored_issues(self) -> list[tuple[int, str]]:
        out = list(self.ignored_issues)
        self.ignored_issues.clear()
        return out

    def list_candidate_issue_numbers(self, per_page: int = 50) -> list[int]:
        return list(self.snapshots.keys())

    def get_ticket_snapshot(self, issue_number: int, known_bot_comment_ids: set[int] | None = None) -> TicketSnapshot:
        return self.snapshots[issue_number]

    def add_comment(self, issue_number: int, body: str) -> int:
        self._next_cid += 1
        self.comments.append((issue_number, body))
        return self._next_cid

    def set_status_label(self, issue_number: int, phase: str) -> bool:
        self.labels.append((issue_number, phase))
        return True


class FakeLLM:
    def __init__(self, extraction: LLMExtraction, redacted_categories: list[str] | None = None) -> None:
        self.extraction = extraction
        self.redacted_categories = list(redacted_categories or [])
        self.calls = 0

    def extract_ticket_params(self, ticket_text: str):
        self.calls += 1
        return (
            self.extraction,
            LLMCallMetrics(prompt_tokens=100, completion_tokens=40, total_tokens=140, latency_ms=10),
            list(self.redacted_categories),
        )


class FakeRunner:
    def __init__(self, fail_times: int = 0, rolled_back: bool = False) -> None:
        self.fail_times = fail_times
        self.rolled_back = rolled_back
        self.deploys: list[dict] = []
        self.destroys: list[str] = []

    @property
    def requires_live_healthcheck(self) -> bool:
        return False

    def run_deploy(self, app_name: str, region: str, team: str, environment: str = "prod", ttl_hours: int = 2) -> DeployOutput:
        self.deploys.append(
            {
                "app_name": app_name,
                "region": region,
                "team": team,
                "environment": environment,
                "ttl_hours": ttl_hours,
            }
        )
        if self.fail_times > 0:
            self.fail_times -= 1
            raise PipelineExecutionError("transient error", rolled_back=self.rolled_back)
        return DeployOutput(
            status="success",
            app_name=app_name,
            namespace=f"app-{app_name}",
            front_url=f"http://127.0.0.1:8080/{app_name}",
            api_url=f"http://127.0.0.1:8080/{app_name}",
            run_id=77,
            duration_sec=2,
        )

    def run_destroy(self, app_name: str, region: str, team: str, environment: str = "prod") -> None:
        self.destroys.append(app_name)


def _make_orchestrator(tmp_path: Path, tracker: FakeTracker, llm: FakeLLM, runner: FakeRunner, max_active_apps: int = 3):
    settings = AgentSettings(
        allowed_issue_authors=("yussf101",),
        allowed_region="francecentral",
        default_ttl_hours=2,
        max_active_apps=max_active_apps,
        pipeline_retry_delay_sec=0,
        state_db_path=tmp_path / "agent_state.db",
        audit_log_path=tmp_path / "audit.jsonl",
    )
    db = StateDB(settings.state_db_path)
    audit = AuditLogger(settings.audit_log_path)
    orch = TicketOrchestrator(
        settings=settings,
        state_db=db,
        audit=audit,
        issue_tracker=tracker,
        llm_client=llm,
        pipeline_runner=runner,
        retry_sleep_fn=lambda _: None,
    )
    return orch, db, audit


def _read_audit_events(audit_path: Path) -> list[dict]:
    return [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_unauthorized_issue_and_comment_are_ignored_and_audited(tmp_path: Path) -> None:
    snap = TicketSnapshot(
        issue_number=1,
        author="yussf101",
        title="Valid deploy",
        body="app: billing-api, region: francecentral, team: platform",
        ignored_unauthorized_authors=["random-attacker"],
        human_comments=[TicketComment(id=1, author="yussf101", text="env: dev")],
    )
    unauth = TicketSnapshot(issue_number=2, author="evil-user", title="/destroy prod", body="x")
    tracker = FakeTracker({1: snap, 2: unauth}, ignored_issues=[(99, "spammer")])
    llm = FakeLLM(LLMExtraction(app_name="billing-api", region="francecentral", team="platform"))
    runner = FakeRunner()
    orch, db, audit = _make_orchestrator(tmp_path, tracker, llm, runner)
    try:
        orch.poll_once()
        events = _read_audit_events(audit.log_path)
        ignored = [e for e in events if e["event"] == "unauthorized_author_ignored"]
        assert {(e["issue_number"], e["author"], e["source"]) for e in ignored} == {
            (99, "spammer", "issue"),
            (2, "evil-user", "issue"),
            (1, "random-attacker", "comment"),
        }
        assert len(runner.destroys) == 0
        assert len(runner.deploys) == 1
        assert llm.calls == 1
    finally:
        db.close()


def test_deploy_pii_audit_cache_hit_and_ttl_sweep(tmp_path: Path) -> None:
    snap = TicketSnapshot(
        issue_number=5,
        author="yussf101",
        title="Deployer orders-api",
        body="Region: France Central, Equipe: core, contact ops@example.com",
    )
    tracker = FakeTracker({5: snap})
    llm = FakeLLM(
        LLMExtraction(app_name="orders-api", region="France Central", team="core", action="deploy"),
        redacted_categories=["email"],
    )
    runner = FakeRunner()
    orch, db, audit = _make_orchestrator(tmp_path, tracker, llm, runner)
    try:
        assert orch.process_issue(5) is True
        assert llm.calls == 1
        assert runner.deploys[0]["ttl_hours"] == 2
        dep = db.get_active_deployment("orders-api")
        assert dep is not None
        assert dep["namespace"] == "app-orders-api"
        assert dep["ttl_hours"] == 2

        # Second pass hits SHA-256 cache (0 extra LLM calls)
        assert orch.process_issue(5) is False
        assert llm.calls == 1

        events = _read_audit_events(audit.log_path)
        assert any(e["event"] == "pii_redacted" and e["categories"] == ["email"] for e in events)

        # TTL sweep destroys expired deployment
        future = (datetime.now(UTC) + timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
        assert orch.sweep_expired_deployments(now_iso=future) == 1
        assert runner.destroys == ["orders-api"]
        assert db.get_active_deployment("orders-api") is None
        events = _read_audit_events(audit.log_path)
        assert any(e["event"] == "ttl_expired_destroyed" for e in events)
    finally:
        db.close()


def test_unified_destroy_guard_rejects_chatops_and_llm_freetext(tmp_path: Path) -> None:
    bad_chatops = TicketSnapshot(issue_number=7, author="yussf101", title="/destroy ../bad;rm", body="")
    bad_freetext = TicketSnapshot(issue_number=8, author="yussf101", title="please destroy ../bad;rm", body="")
    tracker = FakeTracker({7: bad_chatops, 8: bad_freetext})
    llm = FakeLLM(LLMExtraction(action="destroy", app_name="../bad;rm"))
    runner = FakeRunner()
    orch, db, _ = _make_orchestrator(tmp_path, tracker, llm, runner)
    try:
        assert orch.process_issue(7) is True
        assert llm.calls == 0  # ChatOps ran at 0 tokens
        assert orch.process_issue(8) is True
        assert runner.destroys == []
        assert db.get_ticket(7)["status"] == "rejected"
        assert db.get_ticket(8)["status"] == "rejected"
    finally:
        db.close()


def test_quota_block_incomplete_and_retry_rollback(tmp_path: Path) -> None:
    incomplete = TicketSnapshot(issue_number=10, author="yussf101", title="need app", body="orders-api")
    deploy_ok = TicketSnapshot(issue_number=11, author="yussf101", title="deploy app-one", body="full")
    deploy_full = TicketSnapshot(issue_number=12, author="yussf101", title="deploy app-two", body="full")
    tracker = FakeTracker({10: incomplete, 11: deploy_ok, 12: deploy_full})

    llm = FakeLLM(LLMExtraction(app_name="orders-api"))
    runner = FakeRunner(fail_times=1, rolled_back=True)
    orch, db, _ = _make_orchestrator(tmp_path, tracker, llm, runner, max_active_apps=1)
    try:
        assert orch.process_issue(10) is True
        assert db.get_ticket(10)["status"] == "waiting_info"

        # Retry once succeeds after transient rollback
        llm.extraction = LLMExtraction(app_name="app-one", region="francecentral", team="ops")
        assert orch.process_issue(11) is True
        assert db.get_ticket(11)["status"] == "deployed"
        assert len(runner.deploys) == 2

        # Quota full blocks second app
        llm.extraction = LLMExtraction(app_name="app-two", region="francecentral", team="ops")
        assert orch.process_issue(12) is True
        assert db.get_ticket(12)["status"] == "waiting_quota"

        # Persistent failure with rolled_back=True sets ticket status to rolled_back
        db.mark_destroyed("app-one")
        runner.fail_times = 5
        tracker.snapshots[13] = TicketSnapshot(issue_number=13, author="yussf101", title="deploy app-three", body="x")
        llm.extraction = LLMExtraction(app_name="app-three", region="francecentral", team="ops")
        assert orch.process_issue(13) is True
        assert db.get_ticket(13)["status"] == "rolled_back"
    finally:
        db.close()


def test_empty_author_fails_closed_and_spoofed_bot_comment_does_not_suppress(tmp_path: Path) -> None:
    empty_author_snap = TicketSnapshot(
        issue_number=21,
        author="",
        title="deploy demo-app",
        body="app: demo-app, region: francecentral, team: ops",
    )
    owner_with_spoof = TicketSnapshot(
        issue_number=22,
        author="yussf101",
        title="deploy real-app",
        body="app: real-app, region: francecentral, team: ops",
        last_comment_is_bot=False,
        ignored_unauthorized_authors=["spoofing-attacker"],
    )
    tracker = FakeTracker({21: empty_author_snap, 22: owner_with_spoof})
    llm = FakeLLM(LLMExtraction(app_name="real-app", region="francecentral", team="ops"))
    runner = FakeRunner()
    orch, db, audit = _make_orchestrator(tmp_path, tracker, llm, runner)
    try:
        assert orch.process_issue(21) is False
        assert orch.process_issue(22) is True
        assert len(runner.deploys) == 1
        assert runner.deploys[0]["app_name"] == "real-app"

        events = _read_audit_events(audit.log_path)
        ignored = {(e["issue_number"], e["author"], e["source"]) for e in events if e["event"] == "unauthorized_author_ignored"}
        assert (21, "unknown", "issue") in ignored
        assert (22, "spoofing-attacker", "comment") in ignored
    finally:
        db.close()


def test_ttl_sweep_comment_failure_does_not_misreport_destroy_failure(tmp_path: Path) -> None:
    class FailingCommentTracker(FakeTracker):
        def add_comment(self, issue_number: int, body: str) -> int:
            raise RuntimeError("comment endpoint 503")

    tracker = FailingCommentTracker({})
    llm = FakeLLM(LLMExtraction())
    runner = FakeRunner()
    orch, db, audit = _make_orchestrator(tmp_path, tracker, llm, runner)
    try:
        db.mark_deployed(
            app_name="stale-app",
            issue_number=30,
            front_url="http://127.0.0.1:8080",
            api_url="http://127.0.0.1:8080",
            ttl_hours=1,
        )
        future = (datetime.now(UTC) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        assert orch.sweep_expired_deployments(now_iso=future) == 1
        assert runner.destroys == ["stale-app"]
        assert db.get_active_deployment("stale-app") is None

        events = [e["event"] for e in _read_audit_events(audit.log_path)]
        assert "ttl_expired_destroyed" in events
        assert "ttl_expiry_comment_failed" in events
        assert "ttl_destroy_failed" not in events
    finally:
        db.close()
