import re
from pathlib import Path

from app.config import Settings
from app.main import create_app
from app.repository import InMemoryRepository
from fastapi.testclient import TestClient

APP_DIR = Path(__file__).resolve().parents[2]
FORBIDDEN_RE = re.compile(
    r"dev\.azure\.com|ado_pat|ado_org_url|ado_project|work_item_id|azure devops|\bansible\b",
    re.IGNORECASE,
)


def test_404_error_detail_is_english():
    settings = Settings(database_url=None, allowed_origins=["*"], app_version="1.0.0", log_level="INFO")
    with TestClient(create_app(repository=InMemoryRepository(), settings=settings)) as c:
        r = c.get("/api/items/999")
    assert r.status_code == 404
    assert "not found" in r.json()["detail"].lower()


def test_frontend_uses_same_origin_api_url():
    cfg = (APP_DIR / "frontend" / "config.js").read_text(encoding="utf-8")
    assert 'window.API_URL = "";' in cfg


def test_frontend_contains_kubeops_branding():
    index_html = (APP_DIR / "frontend" / "index.html").read_text(encoding="utf-8")
    assert "KubeOps" in index_html


def test_no_legacy_branding_in_app():
    offenders = []
    for path in APP_DIR.rglob("*"):
        if not path.is_file() or "__pycache__" in path.parts or path.name == "test_debrand.py":
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        match = FORBIDDEN_RE.search(text)
        if match:
            offenders.append(f"{path.relative_to(APP_DIR)}: {match.group(0)}")
    assert offenders == [], f"Legacy branding found: {offenders}"
