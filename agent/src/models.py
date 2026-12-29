import hashlib
import re
from typing import Literal

from pydantic import BaseModel, Field

BOT_MARKER = "[KubeOps-Agent]"
_STRICT_URL_COMMENT_RE = re.compile(
    r"^\s*FRONT_URL=https?://\S+\s+API_URL=https?://\S+\s*$",
    re.IGNORECASE,
)


def is_bot_comment_text(raw_text: str) -> bool:
    text = (raw_text or "").strip()
    if BOT_MARKER in text:
        return True
    return bool(_STRICT_URL_COMMENT_RE.match(text))


class TicketComment(BaseModel):
    id: int
    author: str = ""
    text: str


class TicketSnapshot(BaseModel):
    issue_number: int
    author: str = ""
    title: str
    body: str = ""
    labels: list[str] = Field(default_factory=list)
    human_comments: list[TicketComment] = Field(default_factory=list)
    last_comment_is_bot: bool = False
    ignored_unauthorized_authors: list[str] = Field(default_factory=list)

    def combined_text(self) -> str:
        parts = [f"Title: {self.title.strip()}"]
        if self.body.strip():
            parts.append(f"Description:\n{self.body.strip()}")
        if self.human_comments:
            ordered = sorted(self.human_comments, key=lambda c: c.id)
            joined = "\n---\n".join(f"Comment #{c.id}: {c.text.strip()}" for c in ordered)
            parts.append(f"Comments:\n{joined}")
        return "\n\n".join(parts)

    def content_hash(self) -> str:
        payload = self.combined_text().encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


class LLMExtraction(BaseModel):
    app_name: str | None = None
    region: str | None = None
    team: str | None = None
    environment: str | None = None
    ttl_hours: bool | int | float | str | None = None
    action: Literal["deploy", "destroy", "unknown"] = "deploy"
    missing_fields: list[str] = Field(default_factory=list)
    injection_suspected: bool = False
    clarification: str | None = None


class LLMCallMetrics(BaseModel):
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    latency_ms: int = 0


class GuardrailDecision(BaseModel):
    status: Literal["valid", "incomplete", "rejected"]
    action: Literal["deploy", "destroy", "none"] = "none"
    app_name: str | None = None
    region: str | None = None
    team: str | None = None
    environment: Literal["dev", "staging", "prod"] = "prod"
    ttl_hours: int | None = None
    missing_fields: list[str] = Field(default_factory=list)
    reason: str = ""


class DeployOutput(BaseModel):
    status: str = "success"
    app_name: str
    namespace: str = ""
    front_url: str
    api_url: str
    run_id: int | None = None
    run_url: str | None = None
    duration_sec: int = 0
