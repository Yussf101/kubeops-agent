import logging
import os
import stat
import traceback
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .config import AgentSettings

REDACTED_PLACEHOLDER = "[REDACTED]"


def collect_secret_values(settings: AgentSettings) -> list[str]:
    """Return unique non-empty secret strings sorted longest-first."""
    candidates: set[str] = set()
    for raw in (settings.github_token, settings.openai_api_key):
        val = (raw or "").strip()
        if val:
            candidates.add(val)
    return sorted(candidates, key=lambda s: (-len(s), s))


def redact_text(text: str, secrets: Iterable[str]) -> str:
    """Replace every non-empty secret substring in text with [REDACTED]."""
    if not text:
        return text
    ordered = sorted({s for s in secrets if s}, key=len, reverse=True)
    result = text
    for secret in ordered:
        if secret in result:
            result = result.replace(secret, REDACTED_PLACEHOLDER)
    return result


class SecretRedactingFilter(logging.Filter):
    """Logging filter that scrubs configured secrets from messages, args, and tracebacks."""

    def __init__(self, secrets: Iterable[str]) -> None:
        super().__init__()
        self._secrets = sorted({s for s in secrets if s}, key=len, reverse=True)

    def _redact_value(self, value: Any) -> Any:
        if isinstance(value, str):
            return redact_text(value, self._secrets)
        if not isinstance(value, (int, float, bool, type(None))):
            rendered = str(value)
            scrubbed = redact_text(rendered, self._secrets)
            if scrubbed != rendered:
                return scrubbed
        return value

    def filter(self, record: logging.LogRecord) -> bool:
        if not self._secrets:
            return True

        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg, self._secrets)
        else:
            record.msg = self._redact_value(record.msg)

        if isinstance(record.args, dict):
            record.args = {k: self._redact_value(v) for k, v in record.args.items()}
        elif isinstance(record.args, tuple):
            record.args = tuple(self._redact_value(v) for v in record.args)

        if record.exc_text:
            record.exc_text = redact_text(record.exc_text, self._secrets)
        elif record.exc_info:
            formatted = "".join(traceback.format_exception(*record.exc_info)).rstrip("\n")
            record.exc_text = redact_text(formatted, self._secrets)

        if isinstance(record.stack_info, str):
            record.stack_info = redact_text(record.stack_info, self._secrets)

        return True


def check_env_file_permissions(env_path: Path | None) -> str | None:
    """On POSIX, warn if the loaded .env file is readable/writable by group or others."""
    if os.name != "posix" or env_path is None:
        return None
    path = Path(env_path)
    if not path.exists() or not path.is_file():
        return None

    mode = stat.S_IMODE(path.stat().st_mode)
    if (mode & 0o077) != 0:
        return (
            f"Insecure permissions on {path} (mode {mode:04o}). "
            f"Restrict access with: chmod 600 {path}"
        )
    return None


def _parse_utc_timestamp(raw: str) -> datetime:
    cleaned = raw.strip()
    if len(cleaned) == 10 and cleaned[4] == "-" and cleaned[7] == "-":
        return datetime.strptime(cleaned, "%Y-%m-%d").replace(tzinfo=UTC)

    normalized = cleaned[:-1] + "+00:00" if cleaned.endswith(("Z", "z")) else cleaned
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def check_token_expiration(
    expires_at: str,
    warn_days: int = 7,
    now: datetime | None = None,
) -> tuple[str, str] | None:
    """Validate token expiration timestamp and return (status, message) if action is needed."""
    cleaned = (expires_at or "").strip()
    if not cleaned:
        return None

    ref_now = now or datetime.now(UTC)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=UTC)
    else:
        ref_now = ref_now.astimezone(UTC)

    try:
        expiry = _parse_utc_timestamp(cleaned)
    except ValueError:
        return (
            "invalid_format",
            f"Invalid GITHUB_TOKEN_EXPIRES_AT value '{cleaned}'. Use YYYY-MM-DD or ISO-8601 UTC.",
        )

    delta = expiry - ref_now
    if delta.total_seconds() < 0:
        days_ago = abs(delta.days)
        return (
            "expired",
            f"GITHUB_TOKEN expired on {cleaned} ({days_ago} day(s) ago). Rotate the token immediately.",
        )

    if delta <= timedelta(days=warn_days):
        return (
            "expiring_soon",
            f"GITHUB_TOKEN expires on {cleaned} (in {delta.days} day(s), threshold={warn_days}d). Plan token rotation.",
        )

    return None
