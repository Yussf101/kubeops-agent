import argparse
import inspect
import json
import logging
import sqlite3
import sys
import time
from collections.abc import Callable
from typing import Any

import httpx

from .audit import (
    NAMESPACE_OVERHEAD_HOURLY_USD,
    AuditLogger,
    estimate_azure_app_cost,
    estimate_llm_cost_usd,
    verify_integrity,
)
from .chatops import (
    ChatOpsCommand,
    format_help_comment,
    format_status_comment,
    parse_chatops_command,
)
from .config import AgentSettings
from .github_client import GitHubIssuesClient, IssueTracker
from .guardrails import (
    contains_shell_hazard,
    evaluate_extraction,
    format_rejection_comment,
    slugify_app_name,
    validate_destroy_target,
)
from .healthcheck import verify_deployed_endpoints
from .llm_client import LLMClient, OpenAICompatibleLLMClient
from .models import BOT_MARKER, DeployOutput
from .pipeline_runner import (
    GitHubActionsRunner,
    KindLocalRunner,
    MockPipelineRunner,
    PipelineExecutionError,
    PipelineRunner,
)
from .security import (
    SecretRedactingFilter,
    check_env_file_permissions,
    check_token_expiration,
    collect_secret_values,
    redact_text,
)
from .state_db import StateDB

log = logging.getLogger("kubeops-agent")

_TERMINAL_SAME_HASH_STATES = {
    "deployed",
    "waiting_info",
    "rejected",
    "destroyed",
    "failed",
    "rolled_back",
    "circuit_open",
    "synced_from_tracker",
    "chatops_replied",
}

_RECOVERABLE_ERRORS = (
    PipelineExecutionError,
    httpx.HTTPError,
    LookupError,
    OSError,
    RuntimeError,
    TypeError,
    ValueError,
    sqlite3.Error,
)


def _configure_logging() -> None:
    logging.basicConfig(
        stream=sys.stdout,
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def _install_secret_redaction(settings: AgentSettings) -> SecretRedactingFilter:
    redactor = SecretRedactingFilter(collect_secret_values(settings))
    root = logging.getLogger()
    for target in (root, log, *root.handlers):
        for existing in list(target.filters):
            if isinstance(existing, SecretRedactingFilter):
                target.removeFilter(existing)
        target.addFilter(redactor)
    return redactor


def _run_startup_security_checks(settings: AgentSettings, audit: AuditLogger) -> None:
    perm_warn = check_env_file_permissions(settings.loaded_env_file)
    if perm_warn:
        log.warning("%s", perm_warn)
        audit.log("security_env_perm_warning", detail=perm_warn)

    if settings.github_token_expires_at:
        expiry_alert = check_token_expiration(
            settings.github_token_expires_at,
            warn_days=settings.github_token_warn_days,
        )
        if expiry_alert:
            status, msg = expiry_alert
            log.warning("GitHub token governance alert (%s): %s", status, msg)
            audit.log("security_token_expiry_alert", severity=status, detail=msg)

    if settings.auto_evict_override_blocked:
        msg = "AUTO_EVICT_OLDEST=true ignored: auto-eviction is locked to false by default."
        log.warning("Security governance: %s", msg)
        audit.log("security_auto_evict_locked", detail=msg)


class TicketOrchestrator:
    def __init__(
        self,
        settings: AgentSettings,
        state_db: StateDB,
        audit: AuditLogger,
        issue_tracker: IssueTracker,
        llm_client: LLMClient,
        pipeline_runner: PipelineRunner,
        healthcheck_fn: Callable[..., tuple[bool, str]] = verify_deployed_endpoints,
        retry_sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._settings = settings
        self._db = state_db
        self._audit = audit
        self._tracker = issue_tracker
        self._llm = llm_client
        self._runner = pipeline_runner
        self._healthcheck = healthcheck_fn
        self._retry_sleep = retry_sleep_fn
        self._secrets = collect_secret_values(settings)
        self._allowed_authors = {a.lower() for a in settings.allowed_issue_authors}

    def poll_once(self) -> int:
        self.sweep_expired_deployments()
        issue_numbers = self._tracker.list_candidate_issue_numbers()

        pop_ignored = getattr(self._tracker, "pop_ignored_issues", None)
        if callable(pop_ignored):
            for ignored_issue, ignored_author in pop_ignored():
                self._audit.log(
                    "unauthorized_author_ignored",
                    issue_number=ignored_issue,
                    author=ignored_author,
                    source="issue",
                )

        processed = 0
        for issue_number in issue_numbers:
            try:
                if self.process_issue(issue_number):
                    processed += 1
            except _RECOVERABLE_ERRORS as exc:
                log.exception("Error while processing issue #%s", issue_number)
                self._audit.log(
                    "unhandled_error",
                    issue_number=issue_number,
                    error=redact_text(str(exc), self._secrets),
                )
        return processed

    def sweep_expired_deployments(self, now_iso: str | None = None) -> int:
        expired = self._db.list_expired_deployments(now_iso=now_iso)
        swept = 0
        for dep in expired:
            app_name = str(dep["app_name"])
            namespace = str(dep.get("namespace") or f"app-{app_name}")
            issue_number = int(dep["issue_number"])
            try:
                self._runner.run_destroy(
                    app_name=app_name,
                    region=self._settings.allowed_region,
                    team="platform",
                    environment=str(dep.get("environment") or "prod"),
                )
                self._db.mark_destroyed(app_name)
                self._audit.log(
                    "ttl_expired_destroyed",
                    issue_number=issue_number,
                    app_name=app_name,
                    namespace=namespace,
                    ttl_hours=dep.get("ttl_hours"),
                )
                swept += 1
                try:
                    self._post_bot_comment(
                        issue_number,
                        (
                            f"{BOT_MARKER} FinOps TTL expired for '{app_name}' "
                            f"(namespace '{namespace}', ttl={dep.get('ttl_hours')}h). "
                            "Resources destroyed automatically to stay within budget."
                        ),
                    )
                except _RECOVERABLE_ERRORS as exc:
                    safe_comment_error = redact_text(str(exc), self._secrets)
                    log.warning(
                        "Failed to post TTL expiry comment for '%s' on issue #%s: %s",
                        app_name,
                        issue_number,
                        safe_comment_error,
                    )
                    self._audit.log(
                        "ttl_expiry_comment_failed",
                        issue_number=issue_number,
                        app_name=app_name,
                        namespace=namespace,
                        error=safe_comment_error,
                    )
            except _RECOVERABLE_ERRORS as exc:
                safe_error = redact_text(str(exc), self._secrets)
                log.warning("TTL auto-destroy failed for '%s': %s", app_name, safe_error)
                self._audit.log(
                    "ttl_destroy_failed",
                    issue_number=issue_number,
                    app_name=app_name,
                    namespace=namespace,
                    error=safe_error,
                )
        return swept

    def process_issue(self, issue_number: int) -> bool:
        bot_ids = self._db.get_bot_comment_ids(issue_number)
        snapshot = self._tracker.get_ticket_snapshot(issue_number, known_bot_comment_ids=bot_ids)

        if not snapshot.author or snapshot.author.lower() not in self._allowed_authors:
            self._audit.log(
                "unauthorized_author_ignored",
                issue_number=issue_number,
                author=(snapshot.author or "unknown").lower(),
                source="issue",
            )
            return False

        for unauthorized_commenter in dict.fromkeys(snapshot.ignored_unauthorized_authors):
            self._audit.log(
                "unauthorized_author_ignored",
                issue_number=issue_number,
                author=unauthorized_commenter.lower(),
                source="comment",
            )

        current_hash = snapshot.content_hash()
        existing = self._db.get_ticket(issue_number)

        if existing is not None and existing["last_hash"] == current_hash:
            if existing["status"] in _TERMINAL_SAME_HASH_STATES:
                self._db.record_ticket_check(cache_hit=True)
                return False
            if (
                existing["status"] == "waiting_quota"
                and len(self._db.list_active_deployments()) >= self._settings.max_active_apps
            ):
                self._db.record_ticket_check(cache_hit=True)
                return False

        if existing is None and snapshot.last_comment_is_bot:
            self._db.upsert_ticket(issue_number, current_hash, status="synced_from_tracker")
            self._db.record_ticket_check(cache_hit=True)
            self._audit.log("synced_existing_bot_reply", issue_number=issue_number)
            return False

        self._db.record_ticket_check(cache_hit=False)

        chatops_cmd = parse_chatops_command(snapshot)
        if chatops_cmd is not None:
            return self._handle_chatops(issue_number, current_hash, existing, chatops_cmd)

        prior_llm_calls = int(existing["llm_calls"]) if existing else 0
        if prior_llm_calls >= self._settings.max_llm_calls_per_ticket:
            msg = (
                f"{BOT_MARKER} Safety circuit breaker tripped "
                f"({self._settings.max_llm_calls_per_ticket} LLM analyses on this issue). "
                "Please open a new issue."
            )
            self._post_bot_comment(issue_number, msg)
            self._set_label(issue_number, "circuit_open")
            self._db.upsert_ticket(issue_number, current_hash, status="circuit_open")
            self._audit.log(
                "circuit_breaker_tripped",
                issue_number=issue_number,
                calls=prior_llm_calls,
            )
            return True

        extraction, metrics, redacted_categories = self._llm.extract_ticket_params(
            snapshot.combined_text()
        )
        if redacted_categories:
            self._audit.log(
                "pii_redacted",
                issue_number=issue_number,
                categories=redacted_categories,
            )

        self._db.record_llm_usage(
            issue_number, current_hash, metrics.prompt_tokens, metrics.completion_tokens
        )
        llm_cost_usd = estimate_llm_cost_usd(metrics.prompt_tokens, metrics.completion_tokens)
        self._audit.log(
            "llm_extracted",
            issue_number=issue_number,
            extraction=extraction.model_dump(),
            prompt_tokens=metrics.prompt_tokens,
            completion_tokens=metrics.completion_tokens,
            latency_ms=metrics.latency_ms,
            estimated_usd=llm_cost_usd,
        )

        decision = evaluate_extraction(
            raw_ticket_text=snapshot.combined_text(),
            extraction=extraction,
            allowed_region=self._settings.allowed_region,
            default_ttl_hours=self._settings.default_ttl_hours,
        )

        if decision.status == "incomplete":
            self._post_bot_comment(issue_number, decision.reason)
            self._set_label(issue_number, "waiting_info")
            self._db.upsert_ticket(issue_number, current_hash, status="waiting_info")
            self._audit.log(
                "ticket_incomplete",
                issue_number=issue_number,
                missing_fields=decision.missing_fields,
            )
            log.info("Issue #%s incomplete: missing=%s", issue_number, decision.missing_fields)
            return True

        if decision.status == "rejected":
            self._post_bot_comment(issue_number, format_rejection_comment(decision.reason))
            self._set_label(issue_number, "rejected")
            self._db.upsert_ticket(issue_number, current_hash, status="rejected")
            self._audit.log("ticket_rejected", issue_number=issue_number, reason=decision.reason)
            log.warning("Issue #%s rejected: %s", issue_number, decision.reason)
            return True

        if not (decision.app_name and decision.region and decision.team):
            raise RuntimeError("Validated decision is missing required parameters")

        if decision.action == "destroy":
            return self._handle_destroy(
                issue_number, current_hash, decision.app_name, decision.region, decision.team
            )

        effective_ttl = (
            decision.ttl_hours
            if decision.ttl_hours is not None
            else self._settings.default_ttl_hours
        )
        return self._handle_deploy(
            issue_number=issue_number,
            current_hash=current_hash,
            app_name=decision.app_name,
            region=decision.region,
            team=decision.team,
            environment=decision.environment,
            ttl_hours=effective_ttl,
        )

    def _handle_chatops(
        self,
        issue_number: int,
        current_hash: str,
        existing: dict[str, Any] | None,
        cmd: ChatOpsCommand,
    ) -> bool:
        preserved_status = (
            str(existing["status"])
            if existing and existing.get("status") in _TERMINAL_SAME_HASH_STATES
            else "chatops_replied"
        )

        if cmd.command == "help":
            self._post_bot_comment(
                issue_number,
                format_help_comment(
                    self._settings.allowed_region,
                    default_ttl_hours=self._settings.default_ttl_hours,
                ),
            )
            self._db.upsert_ticket(issue_number, current_hash, status=preserved_status)
            self._audit.log(
                "chatops_executed", issue_number=issue_number, command="help", llm_tokens=0
            )
            return True

        if cmd.command == "status":
            finops = self._db.get_finops_summary()
            active = self._db.list_active_deployments()
            llm_usd = estimate_llm_cost_usd(
                int(finops["prompt_tokens"]), int(finops["completion_tokens"])
            )
            integrity = verify_integrity(self._audit.log_path)
            msg = format_status_comment(
                finops=finops,
                active_deployments=active,
                max_active_apps=self._settings.max_active_apps,
                namespace_hourly_usd=NAMESPACE_OVERHEAD_HOURLY_USD,
                llm_cost_usd=llm_usd,
                audit_integrity=integrity,
            )
            self._post_bot_comment(issue_number, msg)
            self._db.upsert_ticket(issue_number, current_hash, status=preserved_status)
            self._audit.log(
                "chatops_executed", issue_number=issue_number, command="status", llm_tokens=0
            )
            return True

        if cmd.command == "health":
            raw_target = cmd.arg or (
                str(existing["app_name"]) if existing and existing.get("app_name") else None
            )
            if raw_target and contains_shell_hazard(raw_target):
                self._post_bot_comment(
                    issue_number,
                    format_rejection_comment("Forbidden characters detected in /health command."),
                )
                self._db.upsert_ticket(issue_number, current_hash, status=preserved_status)
                self._audit.log(
                    "chatops_rejected", issue_number=issue_number, command="health", llm_tokens=0
                )
                return True

            app_slug = slugify_app_name(raw_target) if raw_target else None
            if not app_slug:
                self._post_bot_comment(
                    issue_number,
                    f"{BOT_MARKER} Usage: /health <app_name> (no active app linked to this issue).",
                )
                self._db.upsert_ticket(issue_number, current_hash, status=preserved_status)
                self._audit.log(
                    "chatops_executed", issue_number=issue_number, command="health", llm_tokens=0
                )
                return True

            dep = self._db.get_active_deployment(app_slug)
            if not dep:
                self._post_bot_comment(
                    issue_number,
                    f"{BOT_MARKER} No active deployment named '{app_slug}' found in local state.",
                )
                self._db.upsert_ticket(issue_number, current_hash, status=preserved_status)
                self._audit.log(
                    "chatops_executed",
                    issue_number=issue_number,
                    command="health",
                    app_name=app_slug,
                    found=False,
                    llm_tokens=0,
                )
                return True

            ok, detail = self._healthcheck(
                str(dep["front_url"]),
                str(dep["api_url"]),
                retries=1,
                delay_sec=1,
            )
            state_label = "OK" if ok else "FAIL"
            self._post_bot_comment(
                issue_number,
                (
                    f"{BOT_MARKER} Healthcheck '{app_slug}' "
                    f"({dep.get('environment') or 'prod'}): {state_label} - {detail}"
                ),
            )
            self._db.upsert_ticket(issue_number, current_hash, status=preserved_status)
            self._audit.log(
                "chatops_executed",
                issue_number=issue_number,
                command="health",
                app_name=app_slug,
                healthy=ok,
                llm_tokens=0,
            )
            return True

        # /destroy <app_name> validated deterministically before any runner call (0 LLM tokens)
        if not cmd.arg:
            self._post_bot_comment(
                issue_number,
                f"{BOT_MARKER} Usage: /destroy <app_name> (specify the application slug to destroy).",
            )
            self._db.upsert_ticket(issue_number, current_hash, status="waiting_info")
            self._audit.log(
                "chatops_executed", issue_number=issue_number, command="destroy", llm_tokens=0
            )
            return True

        app_slug, err = validate_destroy_target(cmd.arg)
        if err or not app_slug:
            self._post_bot_comment(
                issue_number,
                format_rejection_comment(err or "Invalid /destroy target."),
            )
            self._set_label(issue_number, "rejected")
            self._db.upsert_ticket(issue_number, current_hash, status="rejected")
            self._audit.log(
                "chatops_rejected",
                issue_number=issue_number,
                command="destroy",
                reason=err or "invalid slug",
                llm_tokens=0,
            )
            return True

        self._audit.log(
            "chatops_executed",
            issue_number=issue_number,
            command="destroy",
            app_name=app_slug,
            llm_tokens=0,
        )
        return self._handle_destroy(
            issue_number,
            current_hash,
            app_slug,
            self._settings.allowed_region,
            "platform",
        )

    def _handle_destroy(
        self,
        issue_number: int,
        current_hash: str,
        app_name: str,
        region: str,
        team: str,
    ) -> bool:
        try:
            self._runner.run_destroy(app_name=app_name, region=region, team=team)
        except PipelineExecutionError as exc:
            self._record_pipeline_failure(issue_number, current_hash, app_name, exc)
            return True

        namespace = f"app-{app_name}"
        self._db.mark_destroyed(app_name)
        self._set_label(issue_number, "destroyed")
        self._db.upsert_ticket(issue_number, current_hash, status="destroyed", app_name=app_name)
        self._post_bot_comment(
            issue_number,
            f"{BOT_MARKER} Kubernetes namespace '{namespace}' destroyed and quota released.",
        )
        self._audit.log(
            "app_destroyed",
            issue_number=issue_number,
            app_name=app_name,
            namespace=namespace,
        )
        return True

    def _call_runner_deploy(
        self,
        app_name: str,
        region: str,
        team: str,
        environment: str,
        ttl_hours: int,
    ) -> DeployOutput:
        sig = inspect.signature(self._runner.run_deploy)
        kwargs: dict[str, Any] = {
            "app_name": app_name,
            "region": region,
            "team": team,
        }
        if "environment" in sig.parameters:
            kwargs["environment"] = environment
        if "ttl_hours" in sig.parameters:
            kwargs["ttl_hours"] = ttl_hours
        return self._runner.run_deploy(**kwargs)

    def _handle_deploy(
        self,
        issue_number: int,
        current_hash: str,
        app_name: str,
        region: str,
        team: str,
        environment: str = "prod",
        ttl_hours: int = 2,
    ) -> bool:
        if not self._ensure_quota_available(issue_number, current_hash, app_name, region, team):
            return True

        self._set_label(issue_number, "active")
        self._post_bot_comment(
            issue_number,
            (
                f"{BOT_MARKER} Parameters validated (app={app_name}, region={region}, "
                f"team={team}, env={environment}, ttl={ttl_hours}h). "
                "Starting deployment pipeline..."
            ),
        )
        self._db.upsert_ticket(issue_number, current_hash, status="deploying", app_name=app_name)

        max_retries = self._settings.max_pipeline_retries
        output: DeployOutput | None = None
        for attempt in range(max_retries + 1):
            try:
                output = self._call_runner_deploy(
                    app_name=app_name,
                    region=region,
                    team=team,
                    environment=environment,
                    ttl_hours=ttl_hours,
                )
                break
            except PipelineExecutionError as exc:
                safe_error = redact_text(str(exc), self._secrets)
                if attempt < max_retries:
                    log.warning(
                        "Pipeline attempt %s/%s failed for issue #%s (%s): %s. Scheduling retry.",
                        attempt + 1,
                        max_retries + 1,
                        issue_number,
                        app_name,
                        safe_error,
                    )
                    self._audit.log(
                        "pipeline_retry_scheduled",
                        issue_number=issue_number,
                        app_name=app_name,
                        attempt=attempt + 1,
                        max_retries=max_retries,
                        previous_run_id=exc.run_id,
                        rolled_back=exc.rolled_back,
                        error=safe_error,
                    )
                    if self._settings.pipeline_retry_delay_sec > 0:
                        self._retry_sleep(self._settings.pipeline_retry_delay_sec)
                    continue
                self._record_pipeline_failure(issue_number, current_hash, app_name, exc)
                return True

        if output is None:
            return True

        if self._runner.requires_live_healthcheck:
            ok, hc_detail = self._healthcheck(
                output.front_url,
                output.api_url,
                retries=self._settings.healthcheck_retries,
                delay_sec=self._settings.healthcheck_delay_sec,
            )
            if not ok:
                safe_detail = redact_text(hc_detail, self._secrets)
                msg = (
                    f"{BOT_MARKER} Deployment finished but live HTTP health check failed: "
                    f"{safe_detail}"
                )
                self._post_bot_comment(issue_number, msg)
                self._set_label(issue_number, "failed")
                self._db.upsert_ticket(
                    issue_number,
                    current_hash,
                    status="failed",
                    app_name=app_name,
                    pipeline_run_id=output.run_id,
                )
                self._audit.log("healthcheck_failed", issue_number=issue_number, detail=safe_detail)
                return True

        self._publish_success(
            issue_number,
            current_hash,
            team,
            output,
            environment=environment,
            ttl_hours=ttl_hours,
        )
        return True

    def _ensure_quota_available(
        self,
        issue_number: int,
        current_hash: str,
        app_name: str,
        region: str,
        team: str,
    ) -> bool:
        active = self._db.list_active_deployments()
        already_deployed = any(d["app_name"] == app_name for d in active)
        if already_deployed or len(active) < self._settings.max_active_apps:
            return True

        if not self._settings.auto_evict_oldest:
            active_names = ", ".join(d["app_name"] for d in active)
            msg = (
                f"{BOT_MARKER} Active app quota reached "
                f"({len(active)}/{self._settings.max_active_apps} active: {active_names}). "
                "Comment '/destroy <app_name>' to release a slot before deploying."
            )
            self._post_bot_comment(issue_number, msg)
            self._set_label(issue_number, "waiting_quota")
            self._db.upsert_ticket(
                issue_number, current_hash, status="waiting_quota", app_name=app_name
            )
            self._audit.log("quota_blocked", issue_number=issue_number, active_apps=active_names)
            return False

        victim = self._db.oldest_active_deployment(exclude_app=app_name)
        if victim:
            victim_name = str(victim["app_name"])
            log.info("Quota full: auto-evicting oldest deployment '%s'", victim_name)
            self._runner.run_destroy(app_name=victim_name, region=region, team=team)
            self._db.mark_destroyed(victim_name)
            self._audit.log(
                "quota_auto_evicted", issue_number=issue_number, evicted_app=victim_name
            )
        return True

    def _record_pipeline_failure(
        self,
        issue_number: int,
        current_hash: str,
        app_name: str,
        exc: PipelineExecutionError,
    ) -> None:
        safe_error = redact_text(str(exc), self._secrets)
        link_part = f" (logs: {exc.run_url})" if exc.run_url else ""
        if exc.rolled_back:
            comment = (
                f"{BOT_MARKER} Deployment failed for '{app_name}' - auto-rollback completed "
                f"(namespace cleaned up). Detail: {safe_error}{link_part}"
            )
            status = "rolled_back"
            audit_event = "pipeline_rolled_back"
        else:
            comment = (
                f"{BOT_MARKER} Pipeline execution failed for '{app_name}': "
                f"{safe_error}{link_part}"
            )
            status = "failed"
            audit_event = "pipeline_failed"
        self._post_bot_comment(issue_number, comment)
        self._set_label(issue_number, status)
        self._db.upsert_ticket(
            issue_number,
            current_hash,
            status=status,
            app_name=app_name,
            pipeline_run_id=exc.run_id,
        )
        self._audit.log(
            audit_event,
            issue_number=issue_number,
            app_name=app_name,
            run_id=exc.run_id,
            rolled_back=exc.rolled_back,
            error=safe_error,
        )

    def _publish_success(
        self,
        issue_number: int,
        current_hash: str,
        team: str,
        output: DeployOutput,
        environment: str = "prod",
        ttl_hours: int = 2,
    ) -> None:
        ticket_row = self._db.get_ticket(issue_number) or {}
        p_tok = int(ticket_row.get("prompt_tokens") or 0)
        c_tok = int(ticket_row.get("completion_tokens") or 0)
        llm_usd = estimate_llm_cost_usd(p_tok, c_tok)
        az_cost = estimate_azure_app_cost()
        namespace = output.namespace or f"app-{output.app_name}"
        run_info = (
            f"Run #{output.run_id}" + (f" ({output.run_url})" if output.run_url else "")
            if output.run_id
            else f"mode={self._settings.pipeline_mode}"
        )

        summary_comment = (
            f"{BOT_MARKER} Deployment succeeded and verified.\n"
            f"- Application: {output.app_name} (namespace: {namespace}, team: {team}, "
            f"env: {environment}, ttl: {ttl_hours}h)\n"
            f"- Duration: {output.duration_sec}s | {run_info}\n"
            f"- Cloud FinOps: ~${az_cost['namespace_hourly_usd']}/h namespace overhead "
            f"(budget: ${az_cost['monthly_budget_usd']}/mo)\n"
            f"- LLM FinOps: {p_tok + c_tok} tokens ({p_tok} in / {c_tok} out, ~${llm_usd})"
        )
        self._post_bot_comment(issue_number, summary_comment)
        self._post_bot_comment(
            issue_number, f"FRONT_URL={output.front_url}\nAPI_URL={output.api_url}"
        )
        self._set_label(issue_number, "deployed")

        self._db.mark_deployed(
            app_name=output.app_name,
            issue_number=issue_number,
            front_url=output.front_url,
            api_url=output.api_url,
            environment=environment,
            ttl_hours=ttl_hours,
            namespace=namespace,
        )
        self._db.upsert_ticket(
            issue_number,
            current_hash,
            status="deployed",
            app_name=output.app_name,
            pipeline_run_id=output.run_id,
            front_url=output.front_url,
            api_url=output.api_url,
        )
        self._audit.log(
            "deployment_succeeded",
            issue_number=issue_number,
            app_name=output.app_name,
            namespace=namespace,
            environment=environment,
            ttl_hours=ttl_hours,
            front_url=output.front_url,
            api_url=output.api_url,
            run_id=output.run_id,
            duration_sec=output.duration_sec,
            tokens_total=p_tok + c_tok,
        )
        log.info(
            "Issue #%s deployed (%s): FRONT_URL=%s API_URL=%s",
            issue_number,
            namespace,
            output.front_url,
            output.api_url,
        )

    def _set_label(self, issue_number: int, phase: str) -> None:
        if self._settings.update_issue_labels:
            self._tracker.set_status_label(issue_number, phase)

    def _post_bot_comment(self, issue_number: int, text: str) -> None:
        cid = self._tracker.add_comment(issue_number, text)
        self._db.register_bot_comment(issue_number, cid)


def build_orchestrator(settings: AgentSettings) -> TicketOrchestrator:
    state_db = StateDB(settings.state_db_path)
    audit = AuditLogger(settings.audit_log_path)
    tracker = GitHubIssuesClient(settings)
    llm = OpenAICompatibleLLMClient(settings)
    if settings.pipeline_mode == "github":
        runner: PipelineRunner = GitHubActionsRunner(settings)
    elif settings.pipeline_mode == "kind":
        runner = KindLocalRunner(
            script_path=settings.kind_script_path,
            timeout_sec=settings.kind_deploy_timeout_sec,
        )
    else:
        runner = MockPipelineRunner()
    return TicketOrchestrator(
        settings=settings,
        state_db=state_db,
        audit=audit,
        issue_tracker=tracker,
        llm_client=llm,
        pipeline_runner=runner,
    )


def main() -> int:
    _configure_logging()
    parser = argparse.ArgumentParser(description="Autonomous GitHub Issues DevSecOps AI Agent")
    parser.add_argument("--env-file", default=None, help="Path to .env file")
    parser.add_argument("--once", action="store_true", help="Run a single polling iteration and exit")
    parser.add_argument("--stats", action="store_true", help="Print FinOps and quota metrics and exit")
    args = parser.parse_args()

    settings = AgentSettings.from_env(env_file=args.env_file)
    _install_secret_redaction(settings)
    if args.stats:
        db = StateDB(settings.state_db_path)
        print(json.dumps(db.get_finops_summary(), indent=2))
        db.close()
        return 0

    if not settings.github_token:
        log.error("GITHUB_TOKEN is missing. Set it in your environment or --env-file.")
        return 1

    orchestrator = build_orchestrator(settings)
    _run_startup_security_checks(settings, orchestrator._audit)
    log.info(
        "Agent online (mode=%s, repo=%s, region=%s, ttl=%sh, poll=%ss, max_retries=%s)",
        settings.pipeline_mode,
        settings.github_repo,
        settings.allowed_region,
        settings.default_ttl_hours,
        settings.poll_interval_sec,
        settings.max_pipeline_retries,
    )

    if args.once:
        count = orchestrator.poll_once()
        log.info("Single poll finished (issues acted on: %s)", count)
        return 0

    while True:
        orchestrator.poll_once()
        time.sleep(settings.poll_interval_sec)


if __name__ == "__main__":
    raise SystemExit(main())
