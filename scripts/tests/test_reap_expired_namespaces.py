import importlib
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parent.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def _load_reaper():
    return importlib.import_module("reap_expired_namespaces")


def _make_ns(name: str, labels: dict | None = None, annotations: dict | None = None) -> dict:
    return {
        "metadata": {
            "name": name,
            "labels": labels if labels is not None else {},
            "annotations": annotations if annotations is not None else {},
        }
    }


def _fake_completed(args, returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(args=args, returncode=returncode, stdout=stdout, stderr=stderr)


def test_protected_system_namespaces_never_deleted_even_if_mislabeled():
    reaper = _load_reaper()
    protected = [
        "default",
        "kube-system",
        "kube-public",
        "kube-node-lease",
        "kube-flannel",
        "calico-system",
        "tigera-operator",
    ]
    items = [
        _make_ns(
            ns,
            labels={"kubeops.io/managed-by": "kubeops-agent", "kubeops.io/app-name": "sys-app"},
            annotations={"kubeops.io/expires-at": "2020-01-01T00:00:00Z"},
        )
        for ns in protected
    ]
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[:3] == ["kubectl", "get", "namespaces"]:
            return _fake_completed(cmd, stdout=json.dumps({"items": items}))
        raise AssertionError(f"Unexpected mutating command: {cmd}")

    with patch.object(reaper.subprocess, "run", side_effect=fake_run):
        exit_code, summary = reaper.reap_expired_namespaces(
            now_iso="2026-12-29T12:00:00Z",
            dry_run=False,
        )

    assert exit_code == 0
    assert summary["checked"] == len(protected)
    assert summary["reaped"] == []
    assert summary["kept"] == []
    assert summary["errors"] == []
    assert sorted(summary["skipped_malformed"]) == sorted(protected)
    assert len(calls) == 1


def test_mislabeled_non_app_namespace_is_skipped_never_deleted(capsys):
    reaper = _load_reaper()
    items = [
        _make_ns(
            "monitoring",
            labels={"kubeops.io/managed-by": "kubeops-agent", "kubeops.io/app-name": "monitoring"},
            annotations={"kubeops.io/expires-at": "2020-01-01T00:00:00Z"},
        )
    ]
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[:3] == ["kubectl", "get", "namespaces"]:
            return _fake_completed(cmd, stdout=json.dumps({"items": items}))
        raise AssertionError(f"Unexpected mutating command: {cmd}")

    with patch.object(reaper.subprocess, "run", side_effect=fake_run):
        exit_code, summary = reaper.reap_expired_namespaces(
            now_iso="2026-12-29T12:00:00Z",
            dry_run=False,
        )

    captured = capsys.readouterr()
    assert exit_code == 0
    assert summary["checked"] == 1
    assert summary["reaped"] == []
    assert summary["kept"] == []
    assert summary["skipped_malformed"] == ["monitoring"]
    assert summary["errors"] == []
    assert "WARNING" in captured.err
    assert len(calls) == 1


def test_unmanaged_namespace_without_label_is_skipped():
    reaper = _load_reaper()
    items = [
        _make_ns(
            "app-unmanaged",
            labels={"team": "other"},
            annotations={"kubeops.io/expires-at": "2020-01-01T00:00:00Z"},
        )
    ]
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[:3] == ["kubectl", "get", "namespaces"]:
            return _fake_completed(cmd, stdout=json.dumps({"items": items}))
        raise AssertionError(f"Unexpected mutating command: {cmd}")

    with patch.object(reaper.subprocess, "run", side_effect=fake_run):
        exit_code, summary = reaper.reap_expired_namespaces(
            now_iso="2026-12-29T12:00:00Z",
            dry_run=False,
        )

    assert exit_code == 0
    assert summary["reaped"] == []
    assert summary["skipped_malformed"] == ["app-unmanaged"]
    assert summary["errors"] == []
    assert len(calls) == 1


@pytest.mark.parametrize(
    "expires_annotation",
    [
        None,
        "",
        "   ",
        "not-a-timestamp",
        "2020-01-01T00:00:00",
        "2020-01-01 00:00:00",
    ],
)
def test_missing_naive_or_malformed_timestamp_skipped_never_deleted(expires_annotation, capsys):
    reaper = _load_reaper()
    annotations = {} if expires_annotation is None else {"kubeops.io/expires-at": expires_annotation}
    items = [
        _make_ns(
            "app-bad-ts",
            labels={"kubeops.io/managed-by": "kubeops-agent", "kubeops.io/app-name": "bad-ts"},
            annotations=annotations,
        )
    ]
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[:3] == ["kubectl", "get", "namespaces"]:
            return _fake_completed(cmd, stdout=json.dumps({"items": items}))
        raise AssertionError(f"Unexpected mutating command: {cmd}")

    with patch.object(reaper.subprocess, "run", side_effect=fake_run):
        exit_code, summary = reaper.reap_expired_namespaces(
            now_iso="2026-12-29T12:00:00Z",
            dry_run=False,
        )

    captured = capsys.readouterr()
    assert exit_code == 0
    assert summary["reaped"] == []
    assert summary["kept"] == []
    assert summary["skipped_malformed"] == ["app-bad-ts"]
    assert summary["errors"] == []
    assert "WARNING" in captured.err
    assert len(calls) == 1


def test_future_namespace_is_kept():
    reaper = _load_reaper()
    items = [
        _make_ns(
            "app-future-app",
            labels={"kubeops.io/managed-by": "kubeops-agent", "kubeops.io/app-name": "future-app"},
            annotations={"kubeops.io/expires-at": "2026-12-29T14:00:00Z"},
        )
    ]
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[:3] == ["kubectl", "get", "namespaces"]:
            return _fake_completed(cmd, stdout=json.dumps({"items": items}))
        raise AssertionError(f"Unexpected mutating command: {cmd}")

    with patch.object(reaper.subprocess, "run", side_effect=fake_run):
        exit_code, summary = reaper.reap_expired_namespaces(
            now_iso="2026-12-29T12:00:00Z",
            dry_run=False,
        )

    assert exit_code == 0
    assert summary["kept"] == ["app-future-app"]
    assert summary["reaped"] == []
    assert summary["skipped_malformed"] == []
    assert summary["errors"] == []
    assert len(calls) == 1


def test_expired_namespace_with_timezone_offset_is_reaped_with_kube_context():
    reaper = _load_reaper()
    items = [
        _make_ns(
            "app-demo-one",
            labels={"kubeops.io/managed-by": "kubeops-agent", "kubeops.io/app-name": "demo-one"},
            annotations={"kubeops.io/expires-at": "2026-12-29T13:00:00+02:00"},
        )
    ]
    calls = []

    def fake_run(cmd, **kwargs):
        assert kwargs.get("shell") is False
        calls.append(cmd)
        if "get" in cmd and "namespaces" in cmd:
            return _fake_completed(cmd, stdout=json.dumps({"items": items}))
        return _fake_completed(cmd)

    with patch.object(reaper.subprocess, "run", side_effect=fake_run):
        exit_code, summary = reaper.reap_expired_namespaces(
            now_iso="2026-12-29T12:00:00Z",
            dry_run=False,
            kube_context="aks-test",
        )

    assert exit_code == 0
    assert summary["reaped"] == ["app-demo-one"]
    assert summary["errors"] == []
    assert calls == [
        [
            "kubectl",
            "--context",
            "aks-test",
            "get",
            "namespaces",
            "-l",
            "kubeops.io/managed-by=kubeops-agent",
            "-o",
            "json",
        ],
        [
            "helm",
            "--kube-context",
            "aks-test",
            "uninstall",
            "demo-one",
            "-n",
            "app-demo-one",
        ],
        [
            "kubectl",
            "--context",
            "aks-test",
            "delete",
            "namespace",
            "app-demo-one",
            "--ignore-not-found",
            "--wait=true",
        ],
    ]


def test_expired_namespace_derives_release_from_prefix_and_rejects_invalid_slug():
    reaper = _load_reaper()
    items = [
        _make_ns(
            "app-valid-ns",
            labels={"kubeops.io/managed-by": "kubeops-agent"},
            annotations={"kubeops.io/expires-at": "2026-12-29T12:00:00Z"},
        ),
        _make_ns(
            "app-bad_slug!",
            labels={"kubeops.io/managed-by": "kubeops-agent", "kubeops.io/app-name": "bad_slug!"},
            annotations={"kubeops.io/expires-at": "2020-01-01T00:00:00Z"},
        ),
    ]
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[:3] == ["kubectl", "get", "namespaces"]:
            return _fake_completed(cmd, stdout=json.dumps({"items": items}))
        return _fake_completed(cmd)

    with patch.object(reaper.subprocess, "run", side_effect=fake_run):
        exit_code, summary = reaper.reap_expired_namespaces(
            now_iso="2026-12-29T12:00:00Z",
            dry_run=False,
        )

    assert exit_code == 0
    assert summary["reaped"] == ["app-valid-ns"]
    assert summary["skipped_malformed"] == ["app-bad_slug!"]
    assert calls[1] == ["helm", "uninstall", "valid-ns", "-n", "app-valid-ns"]
    assert calls[2] == ["kubectl", "delete", "namespace", "app-valid-ns", "--ignore-not-found", "--wait=true"]


def test_dry_run_logs_candidates_without_calling_helm_or_delete(capsys):
    reaper = _load_reaper()
    items = [
        _make_ns(
            "app-old-demo",
            labels={"kubeops.io/managed-by": "kubeops-agent", "kubeops.io/app-name": "old-demo"},
            annotations={"kubeops.io/expires-at": "2020-01-01T00:00:00Z"},
        )
    ]
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[:3] == ["kubectl", "get", "namespaces"]:
            return _fake_completed(cmd, stdout=json.dumps({"items": items}))
        raise AssertionError(f"Dry-run must not invoke mutating command: {cmd}")

    with patch.object(reaper.subprocess, "run", side_effect=fake_run):
        exit_code, summary = reaper.reap_expired_namespaces(
            now_iso="2026-12-29T12:00:00Z",
            dry_run=True,
        )

    captured = capsys.readouterr()
    assert exit_code == 0
    assert summary["dry_run"] is True
    assert summary["reaped"] == ["app-old-demo"]
    assert summary["errors"] == []
    assert "DRY-RUN" in captured.err
    assert "app-old-demo" in captured.err
    assert len(calls) == 1


def test_already_uninstalled_helm_release_is_tolerated():
    reaper = _load_reaper()
    items = [
        _make_ns(
            "app-orphan",
            labels={"kubeops.io/managed-by": "kubeops-agent", "kubeops.io/app-name": "orphan"},
            annotations={"kubeops.io/expires-at": "2020-01-01T00:00:00Z"},
        )
    ]

    def fake_run(cmd, **kwargs):
        if cmd[:3] == ["kubectl", "get", "namespaces"]:
            return _fake_completed(cmd, stdout=json.dumps({"items": items}))
        if cmd[:2] == ["helm", "uninstall"]:
            return _fake_completed(cmd, returncode=1, stderr="Error: uninstall: Release not loaded: orphan: release: not found")
        if cmd[:3] == ["kubectl", "delete", "namespace"]:
            return _fake_completed(cmd)
        raise AssertionError(f"Unexpected command: {cmd}")

    with patch.object(reaper.subprocess, "run", side_effect=fake_run):
        exit_code, summary = reaper.reap_expired_namespaces(
            now_iso="2026-12-29T12:00:00Z",
            dry_run=False,
        )

    assert exit_code == 0
    assert summary["reaped"] == ["app-orphan"]
    assert summary["errors"] == []


def test_delete_failure_records_error_and_exits_nonzero():
    reaper = _load_reaper()
    items = [
        _make_ns(
            "app-stuck",
            labels={"kubeops.io/managed-by": "kubeops-agent", "kubeops.io/app-name": "stuck"},
            annotations={"kubeops.io/expires-at": "2020-01-01T00:00:00Z"},
        )
    ]

    def fake_run(cmd, **kwargs):
        if cmd[:3] == ["kubectl", "get", "namespaces"]:
            return _fake_completed(cmd, stdout=json.dumps({"items": items}))
        if cmd[:2] == ["helm", "uninstall"]:
            return _fake_completed(cmd)
        if cmd[:3] == ["kubectl", "delete", "namespace"]:
            return _fake_completed(cmd, returncode=1, stderr="forbidden")
        raise AssertionError(f"Unexpected command: {cmd}")

    with patch.object(reaper.subprocess, "run", side_effect=fake_run):
        exit_code, summary = reaper.reap_expired_namespaces(
            now_iso="2026-12-29T12:00:00Z",
            dry_run=False,
        )

    assert exit_code == 1
    assert summary["reaped"] == []
    assert len(summary["errors"]) == 1
    assert "app-stuck" in summary["errors"][0]


def test_helm_non_not_found_failure_records_error_and_skips_ns_delete():
    reaper = _load_reaper()
    items = [
        _make_ns(
            "app-helm-err",
            labels={"kubeops.io/managed-by": "kubeops-agent", "kubeops.io/app-name": "helm-err"},
            annotations={"kubeops.io/expires-at": "2020-01-01T00:00:00Z"},
        )
    ]
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[:3] == ["kubectl", "get", "namespaces"]:
            return _fake_completed(cmd, stdout=json.dumps({"items": items}))
        if cmd[:2] == ["helm", "uninstall"]:
            return _fake_completed(cmd, returncode=1, stderr="Error: Kubernetes cluster unreachable")
        raise AssertionError(f"Should not delete namespace after unexpected helm error: {cmd}")

    with patch.object(reaper.subprocess, "run", side_effect=fake_run):
        exit_code, summary = reaper.reap_expired_namespaces(
            now_iso="2026-12-29T12:00:00Z",
            dry_run=False,
        )

    assert exit_code == 1
    assert summary["reaped"] == []
    assert len(summary["errors"]) == 1
    assert "helm-err" in summary["errors"][0]
    assert len(calls) == 2


def test_cli_outputs_structured_json_summary(capsys):
    reaper = _load_reaper()
    items = [
        _make_ns(
            "app-cli-demo",
            labels={"kubeops.io/managed-by": "kubeops-agent", "kubeops.io/app-name": "cli-demo"},
            annotations={"kubeops.io/expires-at": "2020-01-01T00:00:00Z"},
        )
    ]

    def fake_run(cmd, **kwargs):
        if cmd[:3] == ["kubectl", "get", "namespaces"]:
            return _fake_completed(cmd, stdout=json.dumps({"items": items}))
        raise AssertionError(f"Dry-run must not mutate: {cmd}")

    with patch.object(reaper.subprocess, "run", side_effect=fake_run):
        rc = reaper.main(["--dry-run", "--now", "2026-12-29T12:00:00Z"])

    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert rc == 0
    assert payload == {
        "checked": 1,
        "reaped": ["app-cli-demo"],
        "skipped_malformed": [],
        "kept": [],
        "errors": [],
        "dry_run": True,
    }
