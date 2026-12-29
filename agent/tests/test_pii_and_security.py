import logging
import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from agent.src.config import AgentSettings
from agent.src.models import BOT_MARKER, TicketComment, TicketSnapshot
from agent.src.pii import redact_pii
from agent.src.security import (
    SecretRedactingFilter,
    check_env_file_permissions,
    check_token_expiration,
    collect_secret_values,
    redact_text,
)


def _fake_github_classic() -> str:
    return "ghp_" + "A1b2C3d4" * 4 + "E5f6"


def _fake_github_fine() -> str:
    return "github_pat_" + "Z9y8X7w6" * 3


def _fake_aws_key() -> str:
    return "AKIA" + "1234567890ABCDEF"


def _fake_openai_key() -> str:
    return "sk-" + "x9Y8z7W6" * 3


def _fake_pem_block() -> str:
    header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    footer = "-----END " + "RSA PRIVATE KEY-----"
    return f"{header}\nMIIEowIBAAKCAQEAsynthetic\n{footer}"


def test_redact_pii_scrubs_secrets_emails_and_ipv4_while_preserving_params() -> None:
    gh_classic = _fake_github_classic()
    gh_fine = _fake_github_fine()
    aws_key = _fake_aws_key()
    openai_key = _fake_openai_key()
    pem = _fake_pem_block()
    raw = (
        "app_name: billing-api\n"
        "region: francecentral\n"
        "team: platform\n"
        "version: 1.2.3\n"
        f"owner: ops@example.com\n"
        "internal_ip: 10.0.1.42\n"
        f"pat1={gh_classic}\n"
        f"pat2={gh_fine}\n"
        f"aws={aws_key}\n"
        f"api={openai_key}\n"
        f"{pem}\n"
    )

    redacted, categories = redact_pii(raw)

    assert "app_name: billing-api" in redacted
    assert "region: francecentral" in redacted
    assert "team: platform" in redacted
    assert "version: 1.2.3" in redacted

    for leaked in (gh_classic, gh_fine, aws_key, openai_key, "ops@example.com", "10.0.1.42", "MIIEowIBAAKCAQEAsynthetic"):
        assert leaked not in redacted

    assert "[REDACTED_PEM_KEY]" in redacted
    assert "[REDACTED_GITHUB_TOKEN]" in redacted
    assert "[REDACTED_AWS_KEY]" in redacted
    assert "[REDACTED_API_KEY]" in redacted
    assert "[REDACTED_EMAIL]" in redacted
    assert "[REDACTED_IPV4]" in redacted
    assert categories == [
        "api_key",
        "aws_access_key",
        "email",
        "github_token",
        "ipv4",
        "pem_private_key",
    ]


def test_redact_pii_handles_clean_and_empty_text() -> None:
    text, cats = redact_pii("")
    assert text == ""
    assert cats == []

    clean = "Deploy app_name=orders-api in region=francecentral for team=core"
    text2, cats2 = redact_pii(clean)
    assert text2 == clean
    assert cats2 == []


def test_redact_pii_scrubs_bearer_and_gemini_key() -> None:
    gemini_key = "AIza" + "B" * 35
    bearer = "Bearer " + "YWJj+ZGVm/123456=="
    redacted, cats = redact_pii(f"k={gemini_key} h={bearer}")
    assert gemini_key not in redacted
    assert "YWJj+ZGVm/123456==" not in redacted
    assert cats == ["api_key"]


def test_redact_pii_scrubs_truncated_pem_and_pgp_blocks() -> None:
    rsa_begin = "-----BEGIN " + "RSA PRIVATE KEY-----"
    pgp_begin = "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----"
    pgp_end = "-----END " + "PGP PRIVATE KEY BLOCK-----"

    truncated_before_blank = f"{rsa_begin}\nMIIEtruncatedSecretLine1\nLine2\n\napp_name: safe-app"
    redacted1, cats1 = redact_pii(truncated_before_blank)
    assert "MIIEtruncatedSecretLine1" not in redacted1
    assert "Line2" not in redacted1
    assert "app_name: safe-app" in redacted1
    assert "[REDACTED_PEM_KEY]" in redacted1
    assert cats1 == ["pem_private_key"]

    truncated_eof = f"prefix\n{rsa_begin}\nMIIEtruncatedAtEOF"
    redacted2, cats2 = redact_pii(truncated_eof)
    assert "MIIEtruncatedAtEOF" not in redacted2
    assert "[REDACTED_PEM_KEY]" in redacted2
    assert cats2 == ["pem_private_key"]

    pgp_full = f"{pgp_begin}\nPGPSecretBody==\n{pgp_end}\nregion: francecentral"
    redacted3, cats3 = redact_pii(pgp_full)
    assert "PGPSecretBody" not in redacted3
    assert "region: francecentral" in redacted3
    assert "[REDACTED_PEM_KEY]" in redacted3
    assert cats3 == ["pem_private_key"]


def test_settings_defaults_and_env_parsing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for key in (
        "OPENAI_BASE_URL",
        "OPENAI_MODEL",
        "ALLOWED_ISSUE_AUTHORS",
        "PIPELINE_MODE",
        "DEFAULT_TTL_HOURS",
        "MAX_ACTIVE_APPS",
        "ALLOWED_REGION",
    ):
        monkeypatch.delenv(key, raising=False)

    env_file = tmp_path / "empty.env"
    env_file.write_text("", encoding="utf-8")

    settings = AgentSettings.from_env(env_file=env_file)
    assert settings.openai_chat_url == "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
    assert settings.openai_model == "gemini-2.5-flash"
    assert settings.allowed_issue_authors == ("yussf101",)
    assert settings.default_ttl_hours == 2
    assert settings.max_active_apps == 3
    assert settings.pipeline_mode == "mock"
    assert settings.allowed_region == "francecentral"


def test_settings_rejects_invalid_pipeline_mode(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PIPELINE_MODE", "azure")
    env_file = tmp_path / "empty.env"
    env_file.write_text("", encoding="utf-8")

    with pytest.raises(ValueError, match="PIPELINE_MODE"):
        AgentSettings.from_env(env_file=env_file)


def test_settings_auto_evict_locked_without_unsafe_flag(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("AUTO_EVICT_OLDEST", "true")
    monkeypatch.delenv("ALLOW_UNSAFE_AUTO_EVICT", raising=False)
    env_file = tmp_path / "empty.env"
    env_file.write_text("", encoding="utf-8")

    settings = AgentSettings.from_env(env_file=env_file)
    assert settings.auto_evict_oldest is False
    assert settings.auto_evict_override_blocked is True


def test_secret_redacting_filter_scrubs_messages_and_tracebacks() -> None:
    gh_secret = "tok-gh-secret-value-9876"
    llm_secret = "tok-llm-secret-value-5432"
    settings = AgentSettings(github_token=gh_secret, openai_api_key=llm_secret)
    secrets = collect_secret_values(settings)
    assert gh_secret in secrets
    assert llm_secret in secrets

    filt = SecretRedactingFilter(secrets)
    try:
        raise RuntimeError(f"boom with {gh_secret} and {llm_secret}")
    except RuntimeError:
        import sys

        record = logging.LogRecord(
            name="test",
            level=logging.ERROR,
            pathname=__file__,
            lineno=1,
            msg="failed token=%s key=%s",
            args=(gh_secret, llm_secret),
            exc_info=sys.exc_info(),
        )

    assert filt.filter(record) is True
    assert gh_secret not in record.args[0]
    assert llm_secret not in record.args[1]
    assert record.exc_text is not None
    assert gh_secret not in record.exc_text
    assert llm_secret not in record.exc_text
    assert "[REDACTED]" in record.exc_text
    assert redact_text(f"x={gh_secret}", secrets) == "x=[REDACTED]"


def test_check_token_expiration_states() -> None:
    now = datetime(2026, 6, 1, tzinfo=UTC)
    assert check_token_expiration("", now=now) is None
    assert check_token_expiration((now + timedelta(days=30)).strftime("%Y-%m-%d"), now=now) is None

    soon = check_token_expiration((now + timedelta(days=3)).strftime("%Y-%m-%d"), warn_days=7, now=now)
    assert soon is not None and soon[0] == "expiring_soon"

    expired = check_token_expiration((now - timedelta(days=2)).strftime("%Y-%m-%d"), now=now)
    assert expired is not None and expired[0] == "expired"

    invalid = check_token_expiration("not-a-date", now=now)
    assert invalid is not None and invalid[0] == "invalid_format"


def test_check_env_file_permissions_on_posix(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("KEY=value\n", encoding="utf-8")
    if os.name != "posix":
        assert check_env_file_permissions(env_file) is None
        return

    os.chmod(env_file, 0o644)
    warn = check_env_file_permissions(env_file)
    assert warn is not None
    assert "chmod 600" in warn

    os.chmod(env_file, 0o600)
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o600
    assert check_env_file_permissions(env_file) is None


def test_ticket_snapshot_combined_text_and_bot_marker() -> None:
    assert BOT_MARKER == "[KubeOps-Agent]"
    snap = TicketSnapshot(
        issue_number=42,
        author="yussf101",
        title="Deploy demo",
        body="app: demo-app",
        human_comments=[
            TicketComment(id=2, author="yussf101", text="team: platform"),
            TicketComment(id=1, author="yussf101", text="region: francecentral"),
        ],
    )
    combined = snap.combined_text()
    assert combined.index("region: francecentral") < combined.index("team: platform")
    assert len(snap.content_hash()) == 64
