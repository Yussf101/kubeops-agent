import logging
from typing import Protocol

import httpx

from .config import AgentSettings
from .models import TicketComment, TicketSnapshot, is_bot_comment_text

log = logging.getLogger("kubeops-agent.github")

GITHUB_API_BASE = "https://api.github.com"
_LABEL_PREFIX = "kubeops:"


class IssueTracker(Protocol):
    def list_candidate_issue_numbers(self, per_page: int = 50) -> list[int]: ...

    def get_ticket_snapshot(
        self, issue_number: int, known_bot_comment_ids: set[int] | None = None
    ) -> TicketSnapshot: ...

    def add_comment(self, issue_number: int, body: str) -> int | None: ...

    def set_status_label(self, issue_number: int, phase: str) -> bool: ...


class GitHubIssuesClient:
    def __init__(self, settings: AgentSettings, http_client: httpx.Client | None = None) -> None:
        self._settings = settings
        self._repo = settings.github_repo.strip("/")
        self._base = f"{GITHUB_API_BASE}/repos/{self._repo}"
        self._allowed_authors = {a.lower() for a in settings.allowed_issue_authors}
        self._ignored_issues: list[tuple[int, str]] = []
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if settings.github_token:
            headers["Authorization"] = f"Bearer {settings.github_token}"
        self._headers = headers
        self._client = http_client or httpx.Client(timeout=30.0)

    def pop_ignored_issues(self) -> list[tuple[int, str]]:
        """Drain (issue_number, author) tuples skipped by the author allowlist."""
        ignored = list(self._ignored_issues)
        self._ignored_issues.clear()
        return ignored

    def list_candidate_issue_numbers(self, per_page: int = 50) -> list[int]:
        url = f"{self._base}/issues"
        params = {
            "state": "open",
            "sort": "updated",
            "direction": "desc",
            "per_page": per_page,
        }
        resp = self._client.get(url, headers=self._headers, params=params)
        resp.raise_for_status()
        items = resp.json()
        if not isinstance(items, list):
            return []

        candidates: list[int] = []
        for item in items:
            if not isinstance(item, dict) or "pull_request" in item:
                continue
            number = item.get("number")
            if number is None:
                continue
            author = ((item.get("user") or {}).get("login") or "").strip().lower()
            if author not in self._allowed_authors:
                self._ignored_issues.append((int(number), author or "unknown"))
                log.warning(
                    "Ignoring issue #%s opened by unauthorized author '%s'",
                    number,
                    author or "unknown",
                )
                continue
            candidates.append(int(number))
        return candidates

    def get_ticket_snapshot(
        self, issue_number: int, known_bot_comment_ids: set[int] | None = None
    ) -> TicketSnapshot:
        known_bot_ids = known_bot_comment_ids or set()
        issue_resp = self._client.get(
            f"{self._base}/issues/{issue_number}",
            headers=self._headers,
        )
        issue_resp.raise_for_status()
        issue = issue_resp.json()

        issue_author = ((issue.get("user") or {}).get("login") or "").strip().lower()
        labels = [
            str(lbl.get("name"))
            for lbl in (issue.get("labels") or [])
            if isinstance(lbl, dict) and lbl.get("name")
        ]

        if issue_author not in self._allowed_authors:
            return TicketSnapshot(
                issue_number=issue_number,
                author=issue_author or "unknown",
                title="",
                body="",
                labels=labels,
                human_comments=[],
                last_comment_is_bot=False,
                ignored_unauthorized_authors=[issue_author or "unknown"],
            )

        comments_resp = self._client.get(
            f"{self._base}/issues/{issue_number}/comments",
            headers=self._headers,
            params={"per_page": 100},
        )
        comments_resp.raise_for_status()
        raw_comments = comments_resp.json()
        if not isinstance(raw_comments, list):
            raw_comments = []
        raw_comments.sort(key=lambda c: int(c.get("id", 0)))

        human_comments: list[TicketComment] = []
        ignored_authors: set[str] = set()
        last_is_bot = False

        for comment in raw_comments:
            cid = int(comment.get("id", 0))
            if cid in known_bot_ids:
                last_is_bot = True
                continue

            comment_author = ((comment.get("user") or {}).get("login") or "").strip().lower()
            if not comment_author or comment_author not in self._allowed_authors:
                ignored_authors.add(comment_author or "unknown")
                log.warning(
                    "Ignoring comment #%s on issue #%s by unauthorized author '%s'",
                    cid,
                    issue_number,
                    comment_author or "unknown",
                )
                continue

            raw_body = str(comment.get("body") or "")
            if is_bot_comment_text(raw_body):
                last_is_bot = True
                continue

            last_is_bot = False
            cleaned = raw_body.strip()
            if cleaned:
                human_comments.append(
                    TicketComment(id=cid, author=comment_author, text=cleaned)
                )

        return TicketSnapshot(
            issue_number=issue_number,
            author=issue_author,
            title=str(issue.get("title") or "").strip(),
            body=str(issue.get("body") or "").strip(),
            labels=labels,
            human_comments=human_comments,
            last_comment_is_bot=last_is_bot,
            ignored_unauthorized_authors=sorted(ignored_authors),
        )

    def add_comment(self, issue_number: int, body: str) -> int | None:
        resp = self._client.post(
            f"{self._base}/issues/{issue_number}/comments",
            headers=self._headers,
            json={"body": body},
        )
        resp.raise_for_status()
        cid = resp.json().get("id")
        return int(cid) if cid is not None else None

    def set_status_label(self, issue_number: int, phase: str) -> bool:
        target_label = f"{_LABEL_PREFIX}{phase.strip().lower()}"
        issue_url = f"{self._base}/issues/{issue_number}"
        get_resp = self._client.get(issue_url, headers=self._headers)
        if not get_resp.is_success:
            log.warning("Could not read labels for issue #%s (HTTP %s)", issue_number, get_resp.status_code)
            return False

        existing_labels = [
            str(lbl.get("name"))
            for lbl in (get_resp.json().get("labels") or [])
            if isinstance(lbl, dict) and lbl.get("name")
        ]
        preserved = [lbl for lbl in existing_labels if not lbl.startswith(_LABEL_PREFIX)]
        desired = [*preserved, target_label]

        put_resp = self._client.put(
            f"{issue_url}/labels",
            headers=self._headers,
            json={"labels": desired},
        )
        if not put_resp.is_success:
            log.warning(
                "Could not set label '%s' on issue #%s (HTTP %s)",
                target_label,
                issue_number,
                put_resp.status_code,
            )
            return False
        return True
