"""Render and security-hardening tests for the inventory-app Helm chart."""

from __future__ import annotations

import base64
import shutil
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CHART_DIR = REPO_ROOT / "charts" / "inventory-app"
DEFAULT_EXPIRES_AT = "2026-12-23T18:00:00Z"
TEST_DB_CREDENTIAL = "test-only-db-pass-123"


def _run_helm(*args: str) -> str:
    helm_bin = shutil.which("helm")
    if helm_bin is None:
        pytest.fail("helm binary not found on PATH")
    result = subprocess.run(
        [helm_bin, *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise AssertionError(
            f"helm {' '.join(args)} failed (exit {result.returncode}):\n"
            f"STDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
        )
    return result.stdout


def _render_chart(*extra_args: str, db_credential: str = TEST_DB_CREDENTIAL) -> list[dict[str, Any]]:
    raw = _run_helm(
        "template",
        "demo",
        str(CHART_DIR),
        "--set",
        "appName=demo",
        "--set",
        "team=platform",
        "--set",
        f"expiresAt={DEFAULT_EXPIRES_AT}",
        "--set",
        f"postgres.password={db_credential}",
        *extra_args,
    )
    return [doc for doc in yaml.safe_load_all(raw) if isinstance(doc, dict)]


def _by_kind(docs: list[dict[str, Any]], kind: str) -> list[dict[str, Any]]:
    return [doc for doc in docs if doc.get("kind") == kind]


def _deployment(docs: list[dict[str, Any]], name: str) -> dict[str, Any]:
    for doc in _by_kind(docs, "Deployment"):
        if doc["metadata"]["name"] == name:
            return doc
    raise AssertionError(f"Deployment {name!r} not found in rendered manifests")


def _service(docs: list[dict[str, Any]], name: str) -> dict[str, Any]:
    for doc in _by_kind(docs, "Service"):
        if doc["metadata"]["name"] == name:
            return doc
    raise AssertionError(f"Service {name!r} not found in rendered manifests")


def test_helm_lint_passes() -> None:
    output = _run_helm("lint", str(CHART_DIR), "--set", f"postgres.password={TEST_DB_CREDENTIAL}")
    assert "0 chart(s) failed" in output


def test_empty_postgres_password_fails_render() -> None:
    with pytest.raises(AssertionError, match="postgres.password is required"):
        _run_helm(
            "template",
            "demo",
            str(CHART_DIR),
            "--set",
            "appName=demo",
            "--set",
            "team=platform",
            "--set",
            f"expiresAt={DEFAULT_EXPIRES_AT}",
        )


def test_namespace_metadata_and_ttl_annotation() -> None:
    docs = _render_chart()
    namespaces = _by_kind(docs, "Namespace")
    assert len(namespaces) == 1

    ns = namespaces[0]
    assert ns["metadata"]["name"] == "app-demo"
    annotations = ns["metadata"].get("annotations", {})
    labels = ns["metadata"].get("labels", {})

    assert annotations["kubeops.io/expires-at"] == DEFAULT_EXPIRES_AT
    assert annotations["kubeops.io/team"] == "platform"
    assert annotations["kubeops.io/ttl-hours"] == "2"

    assert "kubeops.io/expires-at" not in labels
    assert labels["kubeops.io/managed-by"] == "kubeops-agent"
    assert labels["kubeops.io/app-name"] == "demo"
    assert labels["kubeops.io/environment"] == "prod"
    assert labels["kubeops.io/team"] == "platform"


def test_create_namespace_false_omits_namespace_manifest() -> None:
    docs = _render_chart("--set", "createNamespace=false")
    assert _by_kind(docs, "Namespace") == []
    assert _by_kind(docs, "ResourceQuota")[0]["metadata"]["namespace"] == "app-demo"


def test_all_deployments_enforce_hardened_security_context_and_resources() -> None:
    docs = _render_chart()
    deployments = _by_kind(docs, "Deployment")
    assert {d["metadata"]["name"] for d in deployments} == {"postgres", "backend", "frontend"}

    for dep in deployments:
        pod_spec = dep["spec"]["template"]["spec"]
        assert pod_spec["automountServiceAccountToken"] is False
        assert pod_spec["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"

        for container in pod_spec["containers"]:
            sc = container["securityContext"]
            assert sc["runAsNonRoot"] is True
            assert sc["allowPrivilegeEscalation"] is False
            assert sc["capabilities"]["drop"] == ["ALL"]
            assert sc["readOnlyRootFilesystem"] is True

            resources = container["resources"]
            assert resources["requests"]["cpu"]
            assert resources["requests"]["memory"]
            assert resources["limits"]["cpu"]
            assert resources["limits"]["memory"]
            assert ":latest" not in container["image"]


def test_postgres_non_root_uid_and_emptydir_mounts() -> None:
    docs = _render_chart()
    dep = _deployment(docs, "postgres")
    pod_spec = dep["spec"]["template"]["spec"]

    assert pod_spec["securityContext"]["runAsUser"] == 70
    assert pod_spec["securityContext"]["runAsGroup"] == 70
    assert pod_spec["securityContext"]["fsGroup"] == 70

    container = pod_spec["containers"][0]
    env_map = {item["name"]: item.get("value") for item in container["env"]}
    assert env_map["PGDATA"] == "/var/lib/postgresql/data/pgdata"

    volume_types = {vol["name"]: vol for vol in pod_spec["volumes"]}
    mounted_paths = {}
    for mount in container["volumeMounts"]:
        mounted_paths[mount["mountPath"]] = mount["name"]

    for path in ("/var/lib/postgresql/data", "/var/run/postgresql", "/tmp"):
        assert path in mounted_paths, f"postgres missing mount at {path}"
        assert "emptyDir" in volume_types[mounted_paths[path]]


def test_frontend_non_root_and_nginx_emptydir_mounts() -> None:
    docs = _render_chart()
    dep = _deployment(docs, "frontend")
    pod_spec = dep["spec"]["template"]["spec"]
    container = pod_spec["containers"][0]

    assert container["securityContext"]["runAsUser"] == 101
    assert container["securityContext"]["runAsGroup"] == 101

    volume_types = {vol["name"]: vol for vol in pod_spec["volumes"]}
    mounted_paths = {m["mountPath"]: m["name"] for m in container["volumeMounts"]}
    for path in ("/tmp", "/var/cache/nginx"):
        assert path in mounted_paths, f"frontend missing mount at {path}"
        assert "emptyDir" in volume_types[mounted_paths[path]]


def test_backend_non_root_and_fault_injection_probe() -> None:
    normal_docs = _render_chart()
    normal_backend = _deployment(normal_docs, "backend")
    normal_container = normal_backend["spec"]["template"]["spec"]["containers"][0]
    assert normal_container["securityContext"]["runAsUser"] == 10001
    assert normal_container["securityContext"]["runAsGroup"] == 10001
    assert normal_container["readinessProbe"]["httpGet"]["path"] == "/health"
    assert normal_container["livenessProbe"]["httpGet"]["path"] == "/health"

    fault_docs = _render_chart("--set", "faultInjection=true")
    fault_backend = _deployment(fault_docs, "backend")
    fault_container = fault_backend["spec"]["template"]["spec"]["containers"][0]
    assert fault_container["readinessProbe"]["httpGet"]["path"] == "/nonexistent-fault-probe"
    assert fault_container["livenessProbe"]["httpGet"]["path"] == "/health"


def test_services_restrict_backend_and_postgres_to_clusterip() -> None:
    docs = _render_chart("--set", "frontend.serviceType=LoadBalancer")
    assert _service(docs, "postgres")["spec"]["type"] == "ClusterIP"
    assert _service(docs, "postgres")["spec"]["ports"][0]["port"] == 5432
    assert _service(docs, "backend")["spec"]["type"] == "ClusterIP"
    assert _service(docs, "backend")["spec"]["ports"][0]["port"] == 8000
    assert _service(docs, "demo-frontend")["spec"]["type"] == "LoadBalancer"
    assert _service(docs, "demo-frontend")["spec"]["ports"][0]["port"] == 8080


def test_resource_quota_and_secret_rendered() -> None:
    docs = _render_chart()
    quotas = _by_kind(docs, "ResourceQuota")
    assert len(quotas) == 1
    assert quotas[0]["metadata"]["namespace"] == "app-demo"
    assert quotas[0]["spec"]["hard"]

    secrets = _by_kind(docs, "Secret")
    assert len(secrets) == 1
    assert secrets[0]["type"] == "Opaque"
    data = secrets[0]["data"]
    decoded = {k: base64.b64decode(v).decode("utf-8") for k, v in data.items()}
    assert decoded["POSTGRES_USER"] == "inventory"
    assert decoded["POSTGRES_DB"] == "inventory"
    assert decoded["POSTGRES_PASSWORD"] == TEST_DB_CREDENTIAL
    parsed = urlparse(decoded["DATABASE_URL"])
    assert parsed.scheme == "postgresql"
    assert parsed.hostname == "postgres"
    assert parsed.port == 5432
    assert parsed.path == "/inventory"
    assert unquote(parsed.username or "") == "inventory"
    assert unquote(parsed.password or "") == TEST_DB_CREDENTIAL


def test_secret_url_encodes_special_characters_in_database_url() -> None:
    special_credential = "test@pass:1/2 space"
    docs = _render_chart(db_credential=special_credential)
    data = _by_kind(docs, "Secret")[0]["data"]
    decoded = {k: base64.b64decode(v).decode("utf-8") for k, v in data.items()}
    assert decoded["POSTGRES_PASSWORD"] == special_credential
    assert "%20" in decoded["DATABASE_URL"]
    assert "+" not in decoded["DATABASE_URL"]
    parsed = urlparse(decoded["DATABASE_URL"])
    assert parsed.hostname == "postgres"
    assert parsed.port == 5432
    assert parsed.path == "/inventory"
    assert unquote(parsed.password or "") == special_credential


def test_invalid_ttl_and_latest_tag_fail_render() -> None:
    with pytest.raises(AssertionError, match="ttlHours must be an integer between 1 and 72"):
        _render_chart("--set", "ttlHours=73")
    with pytest.raises(AssertionError, match="must not be 'latest'"):
        _render_chart("--set", "images.backend.tag=latest")
    with pytest.raises(AssertionError, match="ISO-8601 UTC timestamp"):
        _render_chart("--set", "expiresAt=not-a-timestamp")


def test_network_policies_default_deny_dns_and_tier_isolation() -> None:
    docs = _render_chart()
    policies = _by_kind(docs, "NetworkPolicy")
    assert policies

    default_deny = [
        p
        for p in policies
        if p["spec"].get("podSelector") == {}
        and set(p["spec"].get("policyTypes", [])) == {"Ingress", "Egress"}
        and not p["spec"].get("ingress")
        and not p["spec"].get("egress")
    ]
    assert default_deny, "Expected a namespace-wide default-deny ingress+egress NetworkPolicy"

    dns_rules = []
    for p in policies:
        for rule in p["spec"].get("egress", []):
            ports = {(item["protocol"], item["port"]) for item in rule.get("ports", [])}
            to_entries = rule.get("to", [])
            has_kube_system = any(
                t.get("namespaceSelector", {})
                .get("matchLabels", {})
                .get("kubernetes.io/metadata.name")
                == "kube-system"
                for t in to_entries
            )
            if has_kube_system and ("UDP", 53) in ports and ("TCP", 53) in ports:
                dns_rules.append(p)
    assert dns_rules, "Expected explicit UDP/TCP port 53 DNS egress to kube-system"

    def has_policy_rule(component: str, direction: str, expected_port: int, peer_component: str | None) -> bool:
        for p in policies:
            if p["spec"].get("podSelector", {}).get("matchLabels", {}).get("app.kubernetes.io/component") != component:
                continue
            for rule in p["spec"].get(direction, []):
                ports = {item["port"] for item in rule.get("ports", [])}
                if expected_port not in ports:
                    continue
                if peer_component is None:
                    return True
                peers = rule.get("from" if direction == "ingress" else "to", [])
                if any(
                    peer.get("podSelector", {}).get("matchLabels", {}).get("app.kubernetes.io/component")
                    == peer_component
                    for peer in peers
                ):
                    return True
        return False

    assert has_policy_rule("frontend", "ingress", 8080, None)
    assert has_policy_rule("frontend", "egress", 8000, "backend")
    assert has_policy_rule("backend", "ingress", 8000, "frontend")
    assert has_policy_rule("backend", "egress", 5432, "postgres")
    assert has_policy_rule("postgres", "ingress", 5432, "backend")
