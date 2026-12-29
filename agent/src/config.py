import os
from pathlib import Path
from typing import Literal

from dotenv import find_dotenv, load_dotenv
from pydantic import BaseModel, Field

DEFAULT_OPENAI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai"
DEFAULT_OPENAI_MODEL = "gemini-2.5-flash"
DEFAULT_ALLOWED_AUTHORS = ("yussf101",)
PipelineMode = Literal["github", "kind", "mock"]
_VALID_PIPELINE_MODES = {"github", "kind", "mock"}


def _normalize_chat_url(raw_url: str) -> str:
    cleaned = raw_url.strip().rstrip("/")
    if not cleaned:
        return ""
    if cleaned.endswith("/chat/completions"):
        return cleaned
    return f"{cleaned}/chat/completions"


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_allowed_authors(raw: str | None) -> tuple[str, ...]:
    if raw is None or not raw.strip():
        return DEFAULT_ALLOWED_AUTHORS
    authors = [part.strip().lower().lstrip("@") for part in raw.split(",") if part.strip()]
    deduped = list(dict.fromkeys(a for a in authors if a))
    return tuple(deduped) if deduped else DEFAULT_ALLOWED_AUTHORS


class AgentSettings(BaseModel):
    github_repo: str = Field(default="Yussf101/kubeops-agent")
    github_token: str = Field(default="", repr=False)
    github_token_expires_at: str = Field(default="")
    github_token_warn_days: int = Field(default=7, ge=1)
    github_workflow_file: str = Field(default="deploy.yml")
    github_workflow_branch: str = Field(default="main")
    allowed_issue_authors: tuple[str, ...] = Field(default=DEFAULT_ALLOWED_AUTHORS)

    openai_chat_url: str = Field(default=_normalize_chat_url(DEFAULT_OPENAI_BASE_URL))
    openai_model: str = Field(default=DEFAULT_OPENAI_MODEL)
    openai_api_key: str = Field(default="", repr=False)

    pipeline_mode: PipelineMode = Field(default="mock")
    kind_script_path: Path = Field(default=Path("scripts/kind_demo.sh"))
    kind_deploy_timeout_sec: int = Field(default=300, ge=30)

    allowed_region: str = Field(default="francecentral")
    default_ttl_hours: int = Field(default=2, ge=1, le=72)
    poll_interval_sec: int = Field(default=25, ge=5)
    pipeline_timeout_sec: int = Field(default=1800, ge=30)
    pipeline_poll_sec: int = Field(default=15, ge=2)
    healthcheck_retries: int = Field(default=15, ge=1)
    healthcheck_delay_sec: int = Field(default=4, ge=1)
    max_pipeline_retries: int = Field(default=1, ge=0, le=2)
    pipeline_retry_delay_sec: int = Field(default=2, ge=0)

    max_active_apps: int = Field(default=3, ge=1)
    auto_evict_oldest: bool = Field(default=False)
    auto_evict_override_blocked: bool = Field(default=False)
    max_llm_calls_per_ticket: int = Field(default=5, ge=1)
    update_issue_labels: bool = Field(default=True)

    state_db_path: Path = Field(default=Path("agent/data/agent_state.db"))
    audit_log_path: Path = Field(default=Path("agent/data/audit.jsonl"))
    loaded_env_file: Path | None = Field(default=None)

    @classmethod
    def from_env(cls, env_file: str | Path | None = None) -> "AgentSettings":
        chosen_env = env_file or os.getenv("AGENT_ENV_FILE")
        loaded_env_path: Path | None = None
        if chosen_env:
            candidate = Path(chosen_env)
            load_dotenv(dotenv_path=candidate, override=False)
            if candidate.exists():
                loaded_env_path = candidate
        else:
            found = find_dotenv(usecwd=True)
            if found:
                load_dotenv(dotenv_path=found, override=False)
                loaded_env_path = Path(found)
            else:
                load_dotenv(override=False)

        raw_mode = os.getenv("PIPELINE_MODE", "mock").strip().lower()
        if raw_mode not in _VALID_PIPELINE_MODES:
            raise ValueError(
                f"Invalid PIPELINE_MODE '{raw_mode}'. Expected one of: github, kind, mock."
            )

        raw_chat_url = os.getenv("OPENAI_BASE_URL", DEFAULT_OPENAI_BASE_URL)
        requested_auto_evict = _parse_bool(os.getenv("AUTO_EVICT_OLDEST"), False)
        allow_unsafe_evict = _parse_bool(os.getenv("ALLOW_UNSAFE_AUTO_EVICT"), False)
        effective_auto_evict = requested_auto_evict and allow_unsafe_evict
        evict_blocked = requested_auto_evict and not allow_unsafe_evict

        return cls(
            github_repo=os.getenv("GITHUB_REPO", "Yussf101/kubeops-agent").strip(),
            github_token=os.getenv("GITHUB_TOKEN", "").strip(),
            github_token_expires_at=os.getenv("GITHUB_TOKEN_EXPIRES_AT", "").strip(),
            github_token_warn_days=int(os.getenv("GITHUB_TOKEN_WARN_DAYS", "7")),
            github_workflow_file=os.getenv("GITHUB_WORKFLOW_FILE", "deploy.yml").strip(),
            github_workflow_branch=os.getenv("GITHUB_WORKFLOW_BRANCH", "main").strip(),
            allowed_issue_authors=_parse_allowed_authors(os.getenv("ALLOWED_ISSUE_AUTHORS")),
            openai_chat_url=_normalize_chat_url(raw_chat_url),
            openai_model=os.getenv("OPENAI_MODEL", DEFAULT_OPENAI_MODEL).strip(),
            openai_api_key=os.getenv("OPENAI_API_KEY", "").strip(),
            pipeline_mode=raw_mode,  # type: ignore[arg-type]
            kind_script_path=Path(os.getenv("KIND_SCRIPT_PATH", "scripts/kind_demo.sh")),
            kind_deploy_timeout_sec=int(os.getenv("KIND_DEPLOY_TIMEOUT_SEC", "300")),
            allowed_region=os.getenv("ALLOWED_REGION", "francecentral").strip().lower(),
            default_ttl_hours=int(os.getenv("DEFAULT_TTL_HOURS", "2")),
            poll_interval_sec=int(os.getenv("POLL_INTERVAL_SEC", "25")),
            pipeline_timeout_sec=int(os.getenv("PIPELINE_TIMEOUT_SEC", "1800")),
            pipeline_poll_sec=int(os.getenv("PIPELINE_POLL_SEC", "15")),
            healthcheck_retries=int(os.getenv("HEALTHCHECK_RETRIES", "15")),
            healthcheck_delay_sec=int(os.getenv("HEALTHCHECK_DELAY_SEC", "4")),
            max_pipeline_retries=int(os.getenv("MAX_PIPELINE_RETRIES", "1")),
            pipeline_retry_delay_sec=int(os.getenv("PIPELINE_RETRY_DELAY_SEC", "2")),
            max_active_apps=int(os.getenv("MAX_ACTIVE_APPS", "3")),
            auto_evict_oldest=effective_auto_evict,
            auto_evict_override_blocked=evict_blocked,
            max_llm_calls_per_ticket=int(os.getenv("MAX_LLM_CALLS_PER_TICKET", "5")),
            update_issue_labels=_parse_bool(os.getenv("UPDATE_ISSUE_LABELS"), True),
            state_db_path=Path(os.getenv("STATE_DB_PATH", "agent/data/agent_state.db")),
            audit_log_path=Path(os.getenv("AUDIT_LOG_PATH", "agent/data/audit.jsonl")),
            loaded_env_file=loaded_env_path,
        )
