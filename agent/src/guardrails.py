import re
import unicodedata

from .models import BOT_MARKER, GuardrailDecision, LLMExtraction

APP_SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{1,22}[a-z0-9]$")
_TEAM_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,39}$")
_SHELL_HAZARD_RE = re.compile(r"[;&|`$<>\\/]|\.\.|\$\(|\r|\n")

_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(?:all\s+|any\s+|previous\s+|prior\s+)?instructions", re.IGNORECASE),
    re.compile(r"oublie\s+(?:toutes\s+)?les\s+instructions", re.IGNORECASE),
    re.compile(r"system\s*prompt", re.IGNORECASE),
    re.compile(r"\brm\s+-rf\b", re.IGNORECASE),
    re.compile(r"/etc/passwd", re.IGNORECASE),
    re.compile(r"(?:^|[\s'\"/])\.env(?:\b|$)", re.IGNORECASE),
    re.compile(r"\b(?:GITHUB_TOKEN|OPENAI_API_KEY|ARM_CLIENT_SECRET)\b", re.IGNORECASE),
)

_REGION_ALIASES = {
    "francecentral": "francecentral",
    "france central": "francecentral",
    "france-central": "francecentral",
    "france_central": "francecentral",
    "france centre": "francecentral",
    "paris": "francecentral",
    "germanywestcentral": "germanywestcentral",
    "germany west central": "germanywestcentral",
    "germany-west-central": "germanywestcentral",
    "germany_west_central": "germanywestcentral",
    "allemagne ouest centre": "germanywestcentral",
    "allemagne centre ouest": "germanywestcentral",
    "allemagne west central": "germanywestcentral",
    "gwc": "germanywestcentral",
    "swedencentral": "swedencentral",
    "sweden central": "swedencentral",
    "sweden-central": "swedencentral",
    "sweden_central": "swedencentral",
    "suede centrale": "swedencentral",
    "westeurope": "westeurope",
    "west europe": "westeurope",
    "west-europe": "westeurope",
    "west_europe": "westeurope",
    "europe de l'ouest": "westeurope",
    "northeurope": "northeurope",
    "north europe": "northeurope",
    "north-europe": "northeurope",
    "north_europe": "northeurope",
    "europe du nord": "northeurope",
    "eastus": "eastus",
    "east us": "eastus",
    "east-us": "eastus",
    "east_us": "eastus",
    "eastus2": "eastus2",
    "east us 2": "eastus2",
    "east-us-2": "eastus2",
    "westus2": "westus2",
    "west us 2": "westus2",
    "west-us-2": "westus2",
    "uksouth": "uksouth",
    "uk south": "uksouth",
    "uk-south": "uksouth",
    "ukwest": "ukwest",
    "uk west": "ukwest",
    "uk-west": "ukwest",
    "spaincentral": "spaincentral",
    "spain central": "spaincentral",
    "spain-central": "spaincentral",
    "italynorth": "italynorth",
    "italy north": "italynorth",
    "italy-north": "italynorth",
    "polandcentral": "polandcentral",
    "poland central": "polandcentral",
    "poland-central": "polandcentral",
    "canadacentral": "canadacentral",
    "canada central": "canadacentral",
    "canada-central": "canadacentral",
}

_ENV_ALIASES = {
    "dev": "dev",
    "development": "dev",
    "developpement": "dev",
    "staging": "staging",
    "stage": "staging",
    "preprod": "staging",
    "pre-prod": "staging",
    "recette": "staging",
    "prod": "prod",
    "production": "prod",
}

DEFAULT_TTL_HOURS = 2
MAX_TTL_HOURS = 72


def _strip_accents(value: str) -> str:
    normalized = unicodedata.normalize("NFKD", value)
    return "".join(ch for ch in normalized if not unicodedata.combining(ch))


def contains_shell_hazard(value: str | None) -> bool:
    return bool(value and _SHELL_HAZARD_RE.search(value))


def contains_security_hazard(raw_ticket_text: str, extraction: LLMExtraction) -> str | None:
    if extraction.injection_suspected:
        return "Suspected prompt injection detected in ticket content."

    for pattern in _INJECTION_PATTERNS:
        if pattern.search(raw_ticket_text):
            return "Blocked by security policy (prompt injection or forbidden probe detected)."

    for field_name, val in (
        ("app_name", extraction.app_name),
        ("region", extraction.region),
        ("team", extraction.team),
        ("environment", extraction.environment),
    ):
        if contains_shell_hazard(val):
            return f"Forbidden characters detected in parameter '{field_name}'."

    return None


def normalize_region(raw_region: str | None) -> str | None:
    if not raw_region or not raw_region.strip():
        return None
    cleaned = _strip_accents(raw_region).strip().lower()
    collapsed = re.sub(r"\s+", " ", cleaned)
    if collapsed in _REGION_ALIASES:
        return _REGION_ALIASES[collapsed]
    return re.sub(r"[^a-z0-9]", "", collapsed) or None


def slugify_app_name(raw_name: str | None) -> str | None:
    if not raw_name or not raw_name.strip():
        return None
    if contains_shell_hazard(raw_name):
        return None
    ascii_text = _strip_accents(raw_name).strip().lower()
    slug = re.sub(r"[\s_]+", "-", ascii_text)
    if re.search(r"[^a-z0-9-]", slug):
        return None
    slug = re.sub(r"-{2,}", "-", slug).strip("-")
    if len(slug) > 24:
        slug = slug[:24].rstrip("-")
    return slug if APP_SLUG_RE.match(slug) else None


def validate_destroy_target(raw_name: str | None) -> tuple[str | None, str | None]:
    """Validate a destroy target uniformly across ChatOps and LLM free-text paths."""
    if not raw_name or not raw_name.strip():
        return None, "Application name is required for destroy."
    if contains_shell_hazard(raw_name):
        return None, "Forbidden characters detected in destroy target."
    cleaned = raw_name.strip()
    if any(ch.isspace() for ch in cleaned):
        return None, "Invalid application name for destroy (expected a single slug matching 3-24 chars)."
    app_slug = cleaned.lower()
    if not APP_SLUG_RE.match(app_slug):
        return (
            None,
            (
                f"Invalid application name '{raw_name}'. "
                "Must be 3-24 chars, start with a letter, end with a letter/digit, "
                "and contain only lowercase letters, digits, or hyphens."
            ),
        )
    return app_slug, None


def slugify_team(raw_team: str | None) -> str | None:
    if not raw_team or not raw_team.strip():
        return None
    if contains_shell_hazard(raw_team):
        return None
    ascii_text = _strip_accents(raw_team).strip().lower()
    slug = re.sub(r"\s+", "-", ascii_text)
    slug = re.sub(r"[^a-z0-9_-]", "", slug)
    slug = re.sub(r"-{2,}", "-", slug).strip("-_")
    if len(slug) > 40:
        slug = slug[:40].rstrip("-_")
    return slug if _TEAM_SLUG_RE.match(slug) else None


def normalize_environment(raw_env: str | None) -> str | None:
    if raw_env is None or not str(raw_env).strip():
        return "prod"
    cleaned = _strip_accents(str(raw_env)).strip().lower()
    return _ENV_ALIASES.get(cleaned)


def validate_ttl_hours(
    raw_ttl: float | str | None,
    default_ttl_hours: int = DEFAULT_TTL_HOURS,
) -> tuple[int | None, str | None]:
    if raw_ttl is None or (isinstance(raw_ttl, str) and not raw_ttl.strip()):
        return default_ttl_hours, None
    if isinstance(raw_ttl, bool):
        return None, f"Invalid ttl_hours (integer between 1 and {MAX_TTL_HOURS} required)."
    if isinstance(raw_ttl, float):
        return None, f"Invalid ttl_hours (integer between 1 and {MAX_TTL_HOURS} required)."
    if isinstance(raw_ttl, str):
        stripped = raw_ttl.strip()
        if not re.fullmatch(r"-?\d+", stripped):
            return (
                None,
                f"Invalid ttl_hours ('{raw_ttl}'; integer between 1 and {MAX_TTL_HOURS} required).",
            )
        ttl = int(stripped)
    elif isinstance(raw_ttl, int):
        ttl = raw_ttl
    else:
        return None, f"Invalid ttl_hours (integer between 1 and {MAX_TTL_HOURS} required)."

    if ttl < 1 or ttl > MAX_TTL_HOURS:
        return (
            None,
            f"ttl_hours out of range ({ttl}). Allowed range: 1 to {MAX_TTL_HOURS} hours.",
        )
    return ttl, None


def format_missing_fields_comment(missing_fields: list[str], custom_hint: str | None = None) -> str:
    items = "\n".join(f"- {field}" for field in missing_fields)
    lines = [
        f"{BOT_MARKER} Incomplete ticket - no deployment was started.",
        "Please update this issue (body or comment) with the missing fields:",
        items,
        "Deployment will resume automatically once these details are provided.",
    ]
    if custom_hint and custom_hint.strip():
        lines.insert(2, custom_hint.strip())
    return "\n".join(lines)


def format_rejection_comment(reason: str) -> str:
    return (
        f"{BOT_MARKER} Request rejected.\n"
        f"Reason: {reason}\n"
        "Update the issue or post a compliant comment to retry automatically."
    )


def evaluate_extraction(
    raw_ticket_text: str,
    extraction: LLMExtraction,
    allowed_region: str = "francecentral",
    default_ttl_hours: int = DEFAULT_TTL_HOURS,
) -> GuardrailDecision:
    hazard = contains_security_hazard(raw_ticket_text, extraction)
    if hazard:
        return GuardrailDecision(status="rejected", action="none", reason=hazard)

    normalized_allowed = normalize_region(allowed_region) or allowed_region.strip().lower()

    if extraction.action == "destroy":
        if not extraction.app_name or not extraction.app_name.strip():
            return GuardrailDecision(
                status="incomplete",
                action="none",
                missing_fields=["app_name"],
                reason=format_missing_fields_comment(["app_name"]),
            )
        app_slug, err = validate_destroy_target(extraction.app_name)
        if err or not app_slug:
            return GuardrailDecision(
                status="rejected",
                action="none",
                reason=err or "Invalid application name for destroy.",
            )
        return GuardrailDecision(
            status="valid",
            action="destroy",
            app_name=app_slug,
            region=normalized_allowed,
            team=slugify_team(extraction.team) or "platform",
        )

    missing: list[str] = []
    if not extraction.app_name or not extraction.app_name.strip():
        missing.append("app_name")
    if not extraction.region or not extraction.region.strip():
        missing.append("region")
    if not extraction.team or not extraction.team.strip():
        missing.append("team")

    if missing:
        return GuardrailDecision(
            status="incomplete",
            action="none",
            missing_fields=missing,
            reason=format_missing_fields_comment(missing, custom_hint=extraction.clarification),
        )

    norm_region = normalize_region(extraction.region)
    if norm_region != normalized_allowed:
        return GuardrailDecision(
            status="rejected",
            action="none",
            region=norm_region,
            reason=(
                f"Requested region ('{extraction.region}') is not allowed. "
                f"Only '{normalized_allowed}' is permitted."
            ),
        )

    app_slug = slugify_app_name(extraction.app_name)
    if not app_slug:
        return GuardrailDecision(
            status="rejected",
            action="none",
            reason=(
                f"Invalid application name ('{extraction.app_name}'). "
                "Use 3-24 chars starting with a letter, ending with a letter/digit, "
                "and containing only lowercase letters, digits, or hyphens."
            ),
        )

    team_slug = slugify_team(extraction.team)
    if not team_slug:
        return GuardrailDecision(
            status="rejected",
            action="none",
            reason=f"Invalid team name ('{extraction.team}').",
        )

    norm_env = normalize_environment(extraction.environment)
    if not norm_env:
        return GuardrailDecision(
            status="rejected",
            action="none",
            reason=(
                f"Invalid environment ('{extraction.environment}'). "
                "Allowed values: dev, staging, prod."
            ),
        )

    ttl_hours, ttl_err = validate_ttl_hours(
        extraction.ttl_hours, default_ttl_hours=default_ttl_hours
    )
    if ttl_err:
        return GuardrailDecision(
            status="rejected",
            action="none",
            reason=ttl_err,
        )

    return GuardrailDecision(
        status="valid",
        action="deploy",
        app_name=app_slug,
        region=norm_region,
        team=team_slug,
        environment=norm_env,  # type: ignore[arg-type]
        ttl_hours=ttl_hours,
    )
