import io
import json
import os
import re
import shutil
import subprocess
import time
import zipfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Protocol

import httpx

from .config import AgentSettings
from .guardrails import APP_SLUG_RE, MAX_TTL_HOURS, slugify_team
from .models import DeployOutput

GITHUB_API_BASE = "https://api.github.com"
_VALID_ENVIRONMENTS = {"dev", "staging", "prod"}
_VALID_ACTIONS = {"deploy", "destroy"}
_FRONT_URL_RE = re.compile(r"^FRONT_URL=(https?://[^\s\"'<>]+)\s*$", re.MULTILINE)
_API_URL_RE = re.compile(r"^API_URL=(https?://[^\s\"'<>]+)\s*$", re.MULTILINE)
_DEPLOY_OK_RE = re.compile(r"^DEPLOY_OK\r?$", re.MULTILINE)
_ROLLED_BACK_RE = re.compile(r"^ROLLED_BACK\r?$", re.MULTILINE)
_DESTROY_OK_RE = re.compile(r"^DESTROY_OK\r?$", re.MULTILINE)
_MAX_ZIP_ENTRIES = 10
_MAX_ARTIFACT_BYTES = 1_048_576


class PipelineExecutionError(RuntimeError):
    def __init__(
        self,
        message: str,
        run_id: int | None = None,
        run_url: str | None = None,
        rolled_back: bool = False,
    ) -> None:
        super().__init__(message)
        self.run_id = run_id
        self.run_url = run_url
        self.rolled_back = rolled_back


class PipelineRunner(Protocol):
    @property
    def requires_live_healthcheck(self) -> bool: ...

    def run_deploy(
        self,
        app_name: str,
        region: str,
        team: str,
        environment: str = "prod",
        ttl_hours: int = 2,
    ) -> DeployOutput: ...

    def run_destroy(
        self,
        app_name: str,
        region: str,
        team: str,
        environment: str = "prod",
    ) -> None: ...


def _validate_slug(app_name: str) -> None:
    if not APP_SLUG_RE.match(app_name):
        raise ValueError(
            f"Invalid app_name '{app_name}' (must match {APP_SLUG_RE.pattern})"
        )


def _validate_environment(environment: str) -> None:
    if environment not in _VALID_ENVIRONMENTS:
        raise ValueError(
            f"Invalid environment '{environment}' (expected dev, staging, or prod)"
        )


def _validate_ttl(ttl_hours: int) -> None:
    if isinstance(ttl_hours, bool) or not isinstance(ttl_hours, int):
        raise TypeError(f"ttl_hours must be an integer between 1 and {MAX_TTL_HOURS}")
    if ttl_hours < 1 or ttl_hours > MAX_TTL_HOURS:
        raise ValueError(f"ttl_hours out of range ({ttl_hours}); allowed 1..{MAX_TTL_HOURS}")


def _extract_deploy_json_from_zip(raw_zip: bytes) -> dict | None:
    with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
        infos = zf.infolist()
        if len(infos) > _MAX_ZIP_ENTRIES:
            raise PipelineExecutionError("Artifact archive contains too many entries.")
        for info in infos:
            member_name = info.filename
            if member_name.startswith(("/", "\\")):
                raise PipelineExecutionError("Artifact archive contains an unsafe absolute path.")
            parts = PurePosixPath(member_name.replace("\\", "/")).parts
            if ".." in parts:
                raise PipelineExecutionError("Artifact archive contains a path traversal entry.")
            if info.file_size > _MAX_ARTIFACT_BYTES:
                raise PipelineExecutionError("Artifact entry exceeds maximum allowed size.")
            basename = parts[-1] if parts else ""
            if basename == "deploy-output.json":
                with zf.open(info) as fp:
                    raw_bytes = fp.read(_MAX_ARTIFACT_BYTES + 1)
                if len(raw_bytes) > _MAX_ARTIFACT_BYTES:
                    raise PipelineExecutionError("Artifact entry exceeds maximum allowed size.")
                payload = json.loads(raw_bytes.decode("utf-8"))
                if not isinstance(payload, dict):
                    raise PipelineExecutionError("deploy-output.json must contain a JSON object.")
                return payload
    return None


class MockPipelineRunner:
    def __init__(self, mock_host: str | None = None) -> None:
        self._mock_host = (mock_host or os.getenv("MOCK_PUBLIC_HOST", "")).strip()
        self._counter = 1000

    @property
    def requires_live_healthcheck(self) -> bool:
        return bool(self._mock_host)

    def run_deploy(
        self,
        app_name: str,
        region: str,
        team: str,
        environment: str = "prod",
        ttl_hours: int = 2,
    ) -> DeployOutput:
        _validate_slug(app_name)
        _validate_environment(environment)
        _validate_ttl(ttl_hours)
        self._counter += 1
        host = self._mock_host if self._mock_host else f"mock-{app_name}.local"
        base_url = f"http://{host}"
        return DeployOutput(
            status="success",
            app_name=app_name,
            namespace=f"app-{app_name}",
            front_url=base_url,
            api_url=base_url,
            run_id=self._counter,
            run_url=f"https://github.com/mock/actions/runs/{self._counter}",
            duration_sec=1,
        )

    def run_destroy(
        self,
        app_name: str,
        region: str,
        team: str,
        environment: str = "prod",
    ) -> None:
        _validate_slug(app_name)
        _validate_environment(environment)
        self._counter += 1


class KindLocalRunner:
    def __init__(self, script_path: Path | None = None, timeout_sec: int = 300) -> None:
        self.script_path = Path(script_path or Path("scripts/kind_demo.sh"))
        self._timeout_sec = timeout_sec

    @property
    def requires_live_healthcheck(self) -> bool:
        return False

    def _bash_executable(self) -> str:
        return shutil.which("bash") or "/bin/bash"

    def run_deploy(
        self,
        app_name: str,
        region: str,
        team: str,
        environment: str = "prod",
        ttl_hours: int = 2,
    ) -> DeployOutput:
        _validate_slug(app_name)
        _validate_environment(environment)
        _validate_ttl(ttl_hours)

        t0 = time.monotonic()
        cmd = [
            self._bash_executable(),
            str(self.script_path),
            "deploy",
            app_name,
            str(ttl_hours),
            environment,
            "false",
        ]
        try:
            proc = subprocess.run(
                cmd,
                shell=False,
                capture_output=True,
                text=True,
                check=False,
                timeout=self._timeout_sec,
            )
        except subprocess.TimeoutExpired as exc:
            raise PipelineExecutionError(
                f"Local kind deployment timed out after {self._timeout_sec}s for '{app_name}'."
            ) from exc

        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        combined = f"{stdout}\n{stderr}"
        rolled_back = bool(_ROLLED_BACK_RE.search(combined))

        if proc.returncode != 0 or not _DEPLOY_OK_RE.search(stdout):
            detail = (stderr.strip() or stdout.strip() or f"exit code {proc.returncode}")[-400:]
            raise PipelineExecutionError(
                f"Local kind deploy failed for '{app_name}': {detail}",
                rolled_back=rolled_back,
            )

        m_front = _FRONT_URL_RE.search(stdout)
        m_api = _API_URL_RE.search(stdout)
        if not m_front or not m_api:
            raise PipelineExecutionError(
                f"Local kind deploy for '{app_name}' did not emit FRONT_URL and API_URL sentinels.",
                rolled_back=rolled_back,
            )

        return DeployOutput(
            status="success",
            app_name=app_name,
            namespace=f"app-{app_name}",
            front_url=m_front.group(1).rstrip("/"),
            api_url=m_api.group(1).rstrip("/"),
            duration_sec=int(time.monotonic() - t0),
        )

    def run_destroy(
        self,
        app_name: str,
        region: str,
        team: str,
        environment: str = "prod",
    ) -> None:
        _validate_slug(app_name)
        _validate_environment(environment)

        cmd = [
            self._bash_executable(),
            str(self.script_path),
            "destroy",
            app_name,
        ]
        try:
            proc = subprocess.run(
                cmd,
                shell=False,
                capture_output=True,
                text=True,
                check=False,
                timeout=self._timeout_sec,
            )
        except subprocess.TimeoutExpired as exc:
            raise PipelineExecutionError(
                f"Local kind destroy timed out after {self._timeout_sec}s for '{app_name}'."
            ) from exc

        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        if proc.returncode != 0 or not _DESTROY_OK_RE.search(stdout):
            detail = (stderr.strip() or stdout.strip() or f"exit code {proc.returncode}")[-400:]
            raise PipelineExecutionError(
                f"Local kind destroy failed for '{app_name}': {detail}"
            )


class GitHubActionsRunner:
    def __init__(
        self,
        settings: AgentSettings,
        http_client: httpx.Client | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._settings = settings
        self._repo = settings.github_repo.strip("/")
        self._base = f"{GITHUB_API_BASE}/repos/{self._repo}"
        self._workflow = settings.github_workflow_file
        self._branch = settings.github_workflow_branch
        self._sleep = sleep_fn
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if settings.github_token:
            headers["Authorization"] = f"Bearer {settings.github_token}"
        self._headers = headers
        self._client = http_client or httpx.Client(timeout=30.0)

    @property
    def requires_live_healthcheck(self) -> bool:
        return True

    def run_deploy(
        self,
        app_name: str,
        region: str,
        team: str,
        environment: str = "prod",
        ttl_hours: int = 2,
    ) -> DeployOutput:
        t0 = time.monotonic()
        run_id, run_url = self._dispatch_and_wait(
            action="deploy",
            app_name=app_name,
            team=team,
            environment=environment,
            ttl_hours=ttl_hours,
        )
        parsed = self._download_deploy_output(run_id)
        if not parsed:
            raise PipelineExecutionError(
                f"Workflow run #{run_id} succeeded but deploy-output.json artifact was not found.",
                run_id=run_id,
                run_url=run_url,
            )
        status = str(parsed.get("status", "success")).lower()
        if status == "rolled_back":
            reason = str(parsed.get("reason") or "auto-rollback triggered")
            raise PipelineExecutionError(
                f"Workflow run #{run_id} rolled back '{app_name}': {reason}",
                run_id=run_id,
                run_url=run_url,
                rolled_back=True,
            )
        if status != "success":
            raise PipelineExecutionError(
                f"Workflow run #{run_id} reported non-success status '{status}'.",
                run_id=run_id,
                run_url=run_url,
            )
        front_url = parsed.get("front_url")
        api_url = parsed.get("api_url")
        if not isinstance(front_url, str) or not front_url.strip():
            raise PipelineExecutionError(
                f"Workflow run #{run_id} deploy-output.json is missing a valid 'front_url'.",
                run_id=run_id,
                run_url=run_url,
            )
        if not isinstance(api_url, str) or not api_url.strip():
            raise PipelineExecutionError(
                f"Workflow run #{run_id} deploy-output.json is missing a valid 'api_url'.",
                run_id=run_id,
                run_url=run_url,
            )
        return DeployOutput(
            status="success",
            app_name=str(parsed.get("app_name") or app_name),
            namespace=str(parsed.get("namespace") or f"app-{app_name}"),
            front_url=front_url.strip().rstrip("/"),
            api_url=api_url.strip().rstrip("/"),
            run_id=run_id,
            run_url=run_url,
            duration_sec=int(time.monotonic() - t0),
        )

    def run_destroy(
        self,
        app_name: str,
        region: str,
        team: str,
        environment: str = "prod",
    ) -> None:
        self._dispatch_and_wait(
            action="destroy",
            app_name=app_name,
            team=team,
            environment=environment,
            ttl_hours=1,
        )

    def _list_recent_runs(self) -> list[dict]:
        resp = self._client.get(
            f"{self._base}/actions/workflows/{self._workflow}/runs",
            headers=self._headers,
            params={
                "event": "workflow_dispatch",
                "branch": self._branch,
                "per_page": 10,
            },
        )
        resp.raise_for_status()
        runs = resp.json().get("workflow_runs") or []
        return [r for r in runs if isinstance(r, dict)]

    def _dispatch_and_wait(
        self,
        action: str,
        app_name: str,
        team: str,
        environment: str,
        ttl_hours: int,
    ) -> tuple[int, str | None]:
        if action not in _VALID_ACTIONS:
            raise ValueError(f"Invalid workflow action '{action}'")
        _validate_slug(app_name)
        _validate_environment(environment)
        _validate_ttl(ttl_hours)
        safe_team = slugify_team(team)
        if not safe_team:
            raise ValueError(f"Invalid team '{team}'")

        known_ids = {int(r["id"]) for r in self._list_recent_runs() if "id" in r}
        max_known_id = max(known_ids, default=0)

        dispatch_payload = {
            "ref": self._branch,
            "inputs": {
                "action": action,
                "app_name": app_name,
                "team": safe_team,
                "environment": environment,
                "ttl_hours": str(ttl_hours),
            },
        }
        resp = self._client.post(
            f"{self._base}/actions/workflows/{self._workflow}/dispatches",
            headers=self._headers,
            json=dispatch_payload,
        )
        resp.raise_for_status()

        deadline = time.monotonic() + self._settings.pipeline_timeout_sec
        run_id: int | None = None
        run_url: str | None = None

        while time.monotonic() < deadline and run_id is None:
            for run in self._list_recent_runs():
                candidate_id = int(run.get("id", 0))
                if candidate_id and candidate_id not in known_ids and candidate_id > max_known_id:
                    run_id = candidate_id
                    run_url = str(run.get("html_url") or "") or None
                    break
            if run_id is None:
                self._sleep(self._settings.pipeline_poll_sec)

        if run_id is None:
            raise PipelineExecutionError(
                f"Timed out waiting for GitHub Actions workflow run to start for '{app_name}'."
            )

        while time.monotonic() < deadline:
            run_resp = self._client.get(
                f"{self._base}/actions/runs/{run_id}",
                headers=self._headers,
            )
            run_resp.raise_for_status()
            run_data = run_resp.json()
            run_url = str(run_data.get("html_url") or run_url or "") or None
            if str(run_data.get("status") or "").lower() == "completed":
                conclusion = str(run_data.get("conclusion") or "").lower()
                if conclusion == "success":
                    return run_id, run_url
                rolled_back = False
                if action == "deploy":
                    try:
                        artifact = self._download_deploy_output(run_id)
                    except (httpx.HTTPError, zipfile.BadZipFile, ValueError, PipelineExecutionError):
                        artifact = None
                    if isinstance(artifact, dict) and str(artifact.get("status", "")).lower() == "rolled_back":
                        rolled_back = True
                raise PipelineExecutionError(
                    f"GitHub Actions run #{run_id} failed (conclusion={conclusion or 'unknown'}).",
                    run_id=run_id,
                    run_url=run_url,
                    rolled_back=rolled_back,
                )
            self._sleep(self._settings.pipeline_poll_sec)

        raise PipelineExecutionError(
            f"Timed out after {self._settings.pipeline_timeout_sec}s waiting for run #{run_id}.",
            run_id=run_id,
            run_url=run_url,
        )

    def _download_deploy_output(self, run_id: int) -> dict | None:
        resp = self._client.get(
            f"{self._base}/actions/runs/{run_id}/artifacts",
            headers=self._headers,
        )
        if not resp.is_success:
            return None
        artifacts = resp.json().get("artifacts") or []
        target = next(
            (a for a in artifacts if isinstance(a, dict) and a.get("name") == "deploy-output"),
            None,
        )
        if not target:
            return None
        download_url = str(target.get("archive_download_url") or "")
        if not download_url:
            return None

        dl_resp = self._client.get(download_url, headers=self._headers, follow_redirects=True)
        if not dl_resp.is_success:
            return None
        return _extract_deploy_json_from_zip(dl_resp.content)
