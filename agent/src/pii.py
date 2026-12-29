import re

_REDACTION_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
            r"(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
            r"|[\s\S]*?(?=\n\s*\n|$))",
            re.IGNORECASE,
        ),
        "[REDACTED_PEM_KEY]",
    ),
    (
        "github_token",
        re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
        ),
        "[REDACTED_GITHUB_TOKEN]",
    ),
    (
        "aws_access_key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]",
    ),
    (
        "api_key",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{35})\b"
            r"|(?i:\bBearer\s+)[A-Za-z0-9._+/=-]{16,}"
        ),
        "[REDACTED_API_KEY]",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "ipv4",
        re.compile(
            r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
            r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])"
        ),
        "[REDACTED_IPV4]",
    ),
)


def redact_pii(text: str) -> tuple[str, list[str]]:
    """Scrub secrets, tokens, emails, and IPv4 addresses before outbound LLM calls."""
    if not text:
        return text, []

    redacted = text
    matched_categories: set[str] = set()
    for category, pattern, placeholder in _REDACTION_RULES:
        updated, count = pattern.subn(placeholder, redacted)
        if count > 0:
            redacted = updated
            matched_categories.add(category)

    return redacted, sorted(matched_categories)
