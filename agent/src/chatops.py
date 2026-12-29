import re
from dataclasses import dataclass
from typing import Any, Literal

from .models import BOT_MARKER, TicketSnapshot

_CHATOPS_LINE_RE = re.compile(
    r"^\s*/(help|status|health|destroy)(?:\s+([^\r\n]+))?\s*$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ChatOpsCommand:
    command: Literal["help", "status", "health", "destroy"]
    arg: str | None = None
    raw_line: str = ""


def _extract_command_from_text(text: str) -> ChatOpsCommand | None:
    if not text:
        return None
    for line in text.replace("\r\n", "\n").split("\n"):
        match = _CHATOPS_LINE_RE.match(line.strip())
        if match:
            cmd = match.group(1).lower()
            raw_arg = (match.group(2) or "").strip() or None
            return ChatOpsCommand(
                command=cmd,  # type: ignore[arg-type]
                arg=raw_arg,
                raw_line=line.strip(),
            )
    return None


def parse_chatops_command(snapshot: TicketSnapshot) -> ChatOpsCommand | None:
    if snapshot.human_comments:
        ordered = sorted(snapshot.human_comments, key=lambda c: c.id)
        return _extract_command_from_text(ordered[-1].text)

    for source in (snapshot.body, snapshot.title):
        cmd = _extract_command_from_text(source)
        if cmd is not None:
            return cmd
    return None


def format_help_comment(allowed_region: str = "francecentral", default_ttl_hours: int = 2) -> str:
    return "\n".join(
        [
            f"{BOT_MARKER} Help - Parameters and ChatOps commands (0 LLM tokens):",
            "Required deployment fields:",
            "- app_name (3-24 chars, starts with a letter, lowercase alphanumeric/hyphens)",
            f"- region (only '{allowed_region}' is allowed)",
            "- team (FinOps owner tag)",
            "Optional fields:",
            "- environment: dev | staging | prod (default: prod)",
            f"- ttl_hours: integer 1..72 (default: {default_ttl_hours}h auto-teardown)",
            "Instant ChatOps commands (0 tokens):",
            "- /status : active namespaces, quota, FinOps burn, and SHA-256 audit integrity",
            "- /health <app> : HTTP / and /health probe against a deployed app",
            "- /destroy <app> : remove Kubernetes namespace and release quota",
            "- /help : show this help message",
        ]
    )


def format_status_comment(
    finops: dict[str, Any],
    active_deployments: list[dict[str, Any]],
    max_active_apps: int,
    namespace_hourly_usd: float,
    llm_cost_usd: float,
    audit_integrity: dict[str, Any],
) -> str:
    active_count = len(active_deployments)
    burn_usd_h = round(active_count * namespace_hourly_usd, 4)

    if active_deployments:
        apps_summary = ", ".join(
            f"{d['namespace']} ({d.get('environment') or 'prod'}"
            + (f", ttl={d['ttl_hours']}h" if d.get("ttl_hours") else "")
            + ")"
            for d in active_deployments
        )
    else:
        apps_summary = "none"

    integrity_label = (
        f"VERIFIED ({audit_integrity.get('total_entries', 0)} entries)"
        if audit_integrity.get("valid", False)
        else f"TAMPERED ({audit_integrity.get('error', 'error')})"
    )

    return "\n".join(
        [
            f"{BOT_MARKER} Platform status (0-token ChatOps):",
            f"- Quota: {active_count}/{max_active_apps} apps | Active: {apps_summary}",
            f"- Cloud FinOps overhead: ~${burn_usd_h}/h (AKS Free Tier baseline)",
            (
                f"- LLM FinOps: {finops.get('total_tokens', 0)} tokens (~${llm_cost_usd}) | "
                f"SHA-256 cache: {finops.get('cache_hit_rate_pct', 0.0)}% "
                f"({finops.get('cache_hits', 0)}/{finops.get('checks_total', 0)})"
            ),
            f"- Audit SHA-256: {integrity_label}",
        ]
    )
