import io
import json
import subprocess
import zipfile
from pathlib import Path

import httpx
import pytest

from agent.src.config import AgentSettings
from agent.src.pipeline_runner import (
    GitHubActionsRunner,
    KindLocalRunner,
    MockPipelineRunner,
    PipelineExecutionError,
)


def _make_artifact_zip(payload: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("deploy-output.json", json.dumps(payload))
    return buf.getvalue()


def test_mock_pipeline_runner_sets_namespace() -> None:
    runner = MockPipelineRunner()
    out = runner.run_deploy("orders-api", "francecentral", "platform", environment="dev", ttl_hours=2)
    assert out.namespace == "app-orders-api"
    assert out.front_url == "http://mock-orders-api.local"
    runner.run_destroy("orders-api", "francecentral", "platform")


def test_kind_local_runner_validates_slug_before_subprocess(monkeypatch: pytest.MonkeyPatch) -> None:
    called = False

    def fake_run(*args, **kwargs):
        nonlocal called
        called = True
        return subprocess.CompletedProcess(args[0], 0, stdout="DEPLOY_OK", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    runner = KindLocalRunner(script_path=Path("scripts/kind_demo.sh"))

    with pytest.raises(ValueError, match="Invalid app_name"):
        runner.run_deploy("../bad;rm", "francecentral", "platform")
    assert called is False


def test_kind_local_runner_parses_sentinels_and_handles_rollback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_cmds: list[list[str]] = []

    def ok_run(cmd, **kwargs):
        captured_cmds.append(cmd)
        assert kwargs.get("shell") is False
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="FRONT_URL=http://127.0.0.1:45678\nAPI_URL=http://127.0.0.1:45678\nDEPLOY_OK\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", ok_run)
    runner = KindLocalRunner(script_path=Path("scripts/kind_demo.sh"))
    out = runner.run_deploy("demo-app", "francecentral", "platform", environment="dev", ttl_hours=3)
    assert out.namespace == "app-demo-app"
    assert out.front_url == "http://127.0.0.1:45678"
    assert out.api_url == "http://127.0.0.1:45678"
    assert captured_cmds[0][1:] == ["scripts/kind_demo.sh", "deploy", "demo-app", "3", "dev", "false"]

    def fake_sentinel_run(cmd, **kwargs):
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="FRONT_URL=http://127.0.0.1:45678\nAPI_URL=http://127.0.0.1:45678\nDEPLOY_OK_FAKE\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_sentinel_run)
    with pytest.raises(PipelineExecutionError):
        runner.run_deploy("demo-app", "francecentral", "platform")

    def rollback_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, stdout="ROLLED_BACK\n", stderr="smoke failed")

    monkeypatch.setattr(subprocess, "run", rollback_run)
    with pytest.raises(PipelineExecutionError) as exc_info:
        runner.run_deploy("demo-app", "francecentral", "platform")
    assert exc_info.value.rolled_back is True

    def destroy_ok(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 0, stdout="DESTROY_OK\n", stderr="")

    monkeypatch.setattr(subprocess, "run", destroy_ok)
    runner.run_destroy("demo-app", "francecentral", "platform")


def test_github_actions_runner_dispatches_without_fault_injection_and_parses_artifact() -> None:
    dispatch_bodies: list[dict] = []
    poll_state = {"calls": 0}
    artifact_bytes = _make_artifact_zip(
        {
            "status": "success",
            "app_name": "demo-app",
            "namespace": "app-demo-app",
            "front_url": "https://demo.example.com",
            "api_url": "https://api.example.com",
        }
    )

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "POST" and path.endswith("/dispatches"):
            dispatch_bodies.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(204)
        if path.endswith("/workflows/deploy.yml/runs"):
            poll_state["calls"] += 1
            if poll_state["calls"] == 1:
                return httpx.Response(200, json={"workflow_runs": [{"id": 100}]})
            return httpx.Response(
                200,
                json={
                    "workflow_runs": [
                        {"id": 101, "html_url": "https://github.com/Yussf101/kubeops-agent/actions/runs/101"},
                        {"id": 100},
                    ]
                },
            )
        if path.endswith("/actions/runs/101"):
            return httpx.Response(
                200,
                json={
                    "id": 101,
                    "status": "completed",
                    "conclusion": "success",
                    "html_url": "https://github.com/Yussf101/kubeops-agent/actions/runs/101",
                },
            )
        if path.endswith("/actions/runs/101/artifacts"):
            return httpx.Response(
                200,
                json={
                    "artifacts": [
                        {
                            "name": "deploy-output",
                            "archive_download_url": "https://api.github.com/artifact/101.zip",
                        }
                    ]
                },
            )
        if path == "/artifact/101.zip":
            return httpx.Response(200, content=artifact_bytes)
        return httpx.Response(404)

    settings = AgentSettings(
        github_repo="Yussf101/kubeops-agent",
        github_token="unit-test-token",
        pipeline_poll_sec=2,
        pipeline_timeout_sec=60,
    )
    runner = GitHubActionsRunner(
        settings,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep_fn=lambda _: None,
    )
    out = runner.run_deploy("demo-app", "francecentral", "platform", environment="prod", ttl_hours=2)

    assert len(dispatch_bodies) == 1
    inputs = dispatch_bodies[0]["inputs"]
    assert "fault_injection" not in inputs
    assert inputs == {
        "action": "deploy",
        "app_name": "demo-app",
        "team": "platform",
        "environment": "prod",
        "ttl_hours": "2",
    }
    assert out.namespace == "app-demo-app"
    assert out.front_url == "https://demo.example.com"
    assert out.run_id == 101


@pytest.mark.parametrize(
    "member_name,content",
    [
        ("../deploy-output.json", b'{"status":"success"}'),
        ("/deploy-output.json", b'{"status":"success"}'),
        ("deploy-output.json", b"a" * (1_048_576 + 10)),
    ],
)
def test_extract_deploy_json_rejects_traversal_and_oversized_entries(
    member_name: str, content: bytes
) -> None:
    from agent.src.pipeline_runner import _extract_deploy_json_from_zip

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(member_name, content)
    with pytest.raises(PipelineExecutionError):
        _extract_deploy_json_from_zip(buf.getvalue())


def test_github_actions_runner_ignores_stale_run_id_and_validates_urls() -> None:
    poll_state = {"calls": 0}
    malformed_artifact = _make_artifact_zip({"status": "success", "app_name": "demo-app"})

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "POST" and path.endswith("/dispatches"):
            return httpx.Response(204)
        if path.endswith("/workflows/deploy.yml/runs"):
            poll_state["calls"] += 1
            if poll_state["calls"] == 1:
                return httpx.Response(200, json={"workflow_runs": [{"id": 200}]})
            if poll_state["calls"] == 2:
                # Stale run ID lower than max_known_id must be ignored
                return httpx.Response(200, json={"workflow_runs": [{"id": 150}, {"id": 200}]})
            return httpx.Response(
                200,
                json={"workflow_runs": [{"id": 201, "html_url": "https://example.com/201"}]},
            )
        if path.endswith("/actions/runs/201"):
            return httpx.Response(
                200,
                json={"id": 201, "status": "completed", "conclusion": "success"},
            )
        if path.endswith("/actions/runs/201/artifacts"):
            return httpx.Response(
                200,
                json={
                    "artifacts": [
                        {
                            "name": "deploy-output",
                            "archive_download_url": "https://api.github.com/artifact/201.zip",
                        }
                    ]
                },
            )
        if path == "/artifact/201.zip":
            return httpx.Response(200, content=malformed_artifact)
        return httpx.Response(404)

    settings = AgentSettings(
        github_repo="Yussf101/kubeops-agent",
        github_token="unit-test-token",
        pipeline_poll_sec=2,
        pipeline_timeout_sec=60,
    )
    runner = GitHubActionsRunner(
        settings,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
        sleep_fn=lambda _: None,
    )
    with pytest.raises(PipelineExecutionError, match="front_url"):
        runner.run_deploy("demo-app", "francecentral", "platform")
