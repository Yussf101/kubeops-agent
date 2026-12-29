#!/usr/bin/env python3
"""Reap expired Kubernetes namespaces managed by KubeOps Agent."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import UTC, datetime
from typing import Any

MANAGED_BY_LABEL = "kubeops.io/managed-by"
MANAGED_BY_VALUE = "kubeops-agent"
APP_NAME_LABEL = "kubeops.io/app-name"
EXPIRES_AT_ANNOTATION = "kubeops.io/expires-at"

PROTECTED_NAMESPACES = frozenset(
    {
        "default",
        "kube-system",
        "kube-public",
        "kube-node-lease",
        "kube-flannel",
        "calico-system",
        "tigera-operator",
    }
)

APP_SLUG_RE = re.compile(r"^[a-z][a-z0-9-]{1,22}[a-z0-9]$")
COMMAND_TIMEOUT_SEC = 120


def parse_utc_timestamp(raw: Any) -> datetime | None:
    """Parse a strict timezone-aware ISO-8601 timestamp into UTC."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    normalized = f"{cleaned[:-1]}+00:00" if cleaned.endswith("Z") else cleaned
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


def _kubectl_cmd(args: list[str], kube_context: str | None) -> list[str]:
    cmd = ["kubectl"]
    if kube_context:
        cmd.extend(["--context", kube_context])
    cmd.extend(args)
    return cmd


def _helm_cmd(args: list[str], kube_context: str | None) -> list[str]:
    cmd = ["helm"]
    if kube_context:
        cmd.extend(["--kube-context", kube_context])
    cmd.extend(args)
    return cmd


def _run_cmd(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        check=False,
        timeout=COMMAND_TIMEOUT_SEC,
    )


def _derive_release_name(ns_name: str, labels: dict[str, Any]) -> str:
    raw_label = labels.get(APP_NAME_LABEL)
    if isinstance(raw_label, str) and raw_label.strip():
        return raw_label.strip()
    if ns_name.startswith("app-"):
        return ns_name[4:]
    return ns_name


def _warn(message: str) -> None:
    print(f"WARNING: {message}", file=sys.stderr)


def reap_expired_namespaces(
    *,
    dry_run: bool = False,
    kube_context: str | None = None,
    now_iso: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """Inspect managed namespaces and uninstall/delete those past expiration."""
    summary: dict[str, Any] = {
        "checked": 0,
        "reaped": [],
        "skipped_malformed": [],
        "kept": [],
        "errors": [],
        "dry_run": dry_run,
    }

    if now_iso is not None:
        now_utc = parse_utc_timestamp(now_iso)
        if now_utc is None:
            summary["errors"].append(f"Invalid --now timestamp (expected timezone-aware ISO-8601): {now_iso!r}")
            return 1, summary
    else:
        now_utc = datetime.now(UTC)

    list_cmd = _kubectl_cmd(
        ["get", "namespaces", "-l", f"{MANAGED_BY_LABEL}={MANAGED_BY_VALUE}", "-o", "json"],
        kube_context,
    )
    try:
        list_proc = _run_cmd(list_cmd)
    except (OSError, subprocess.SubprocessError) as exc:
        summary["errors"].append(f"Failed to execute kubectl get namespaces: {exc}")
        return 1, summary

    if list_proc.returncode != 0:
        detail = (list_proc.stderr or list_proc.stdout or f"exit code {list_proc.returncode}").strip()
        summary["errors"].append(f"kubectl get namespaces failed: {detail}")
        return 1, summary

    try:
        payload = json.loads(list_proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        summary["errors"].append(f"Failed to parse kubectl JSON output: {exc}")
        return 1, summary

    items = payload.get("items")
    if not isinstance(items, list):
        summary["errors"].append("kubectl namespace list output missing 'items' array.")
        return 1, summary

    summary["checked"] = len(items)

    for item in items:
        metadata = item.get("metadata") if isinstance(item, dict) else None
        if not isinstance(metadata, dict):
            _warn("Skipping namespace entry with invalid metadata.")
            summary["skipped_malformed"].append("<unknown>")
            continue

        ns_name = metadata.get("name")
        if not isinstance(ns_name, str) or not ns_name.strip():
            _warn("Skipping namespace entry with missing name.")
            summary["skipped_malformed"].append("<unnamed>")
            continue
        ns_name = ns_name.strip()

        if ns_name in PROTECTED_NAMESPACES:
            _warn(f"Skipping protected system namespace '{ns_name}'.")
            summary["skipped_malformed"].append(ns_name)
            continue

        if not ns_name.startswith("app-"):
            _warn(f"Skipping non-app namespace '{ns_name}' (must start with 'app-').")
            summary["skipped_malformed"].append(ns_name)
            continue

        labels = metadata.get("labels") if isinstance(metadata.get("labels"), dict) else {}
        if labels.get(MANAGED_BY_LABEL) != MANAGED_BY_VALUE:
            _warn(f"Skipping namespace '{ns_name}' missing {MANAGED_BY_LABEL}={MANAGED_BY_VALUE}.")
            summary["skipped_malformed"].append(ns_name)
            continue

        annotations = metadata.get("annotations") if isinstance(metadata.get("annotations"), dict) else {}
        expires_raw = annotations.get(EXPIRES_AT_ANNOTATION)
        expires_dt = parse_utc_timestamp(expires_raw)
        if expires_dt is None:
            _warn(
                f"Skipping namespace '{ns_name}' due to missing, naive, or malformed "
                f"{EXPIRES_AT_ANNOTATION}: {expires_raw!r}."
            )
            summary["skipped_malformed"].append(ns_name)
            continue

        if expires_dt > now_utc:
            summary["kept"].append(ns_name)
            continue

        release_name = _derive_release_name(ns_name, labels)
        if not APP_SLUG_RE.match(release_name):
            _warn(
                f"Skipping expired namespace '{ns_name}' due to invalid derived release name {release_name!r}."
            )
            summary["skipped_malformed"].append(ns_name)
            continue

        if dry_run:
            print(
                f"[DRY-RUN] Would reap namespace={ns_name} release={release_name} "
                f"expires_at={expires_dt.isoformat()}",
                file=sys.stderr,
            )
            summary["reaped"].append(ns_name)
            continue

        uninstall_cmd = _helm_cmd(["uninstall", release_name, "-n", ns_name], kube_context)
        try:
            helm_proc = _run_cmd(uninstall_cmd)
        except (OSError, subprocess.SubprocessError) as exc:
            summary["errors"].append(f"helm uninstall failed for release '{release_name}' in '{ns_name}': {exc}")
            continue

        if helm_proc.returncode != 0:
            helm_detail = f"{helm_proc.stderr or ''} {helm_proc.stdout or ''}".strip()
            if "not found" not in helm_detail.lower():
                summary["errors"].append(
                    f"helm uninstall failed for release '{release_name}' in '{ns_name}': "
                    f"{helm_detail or f'exit code {helm_proc.returncode}'}"
                )
                continue

        delete_cmd = _kubectl_cmd(
            ["delete", "namespace", ns_name, "--ignore-not-found", "--wait=true"],
            kube_context,
        )
        try:
            del_proc = _run_cmd(delete_cmd)
        except (OSError, subprocess.SubprocessError) as exc:
            summary["errors"].append(f"kubectl delete namespace failed for '{ns_name}': {exc}")
            continue

        if del_proc.returncode != 0:
            del_detail = (del_proc.stderr or del_proc.stdout or f"exit code {del_proc.returncode}").strip()
            summary["errors"].append(f"kubectl delete namespace failed for '{ns_name}': {del_detail}")
            continue

        summary["reaped"].append(ns_name)

    return (1 if summary["errors"] else 0), summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Delete expired KubeOps-managed Kubernetes namespaces."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Log expired namespace candidates without running helm uninstall or kubectl delete.",
    )
    parser.add_argument(
        "--kube-context",
        default=None,
        help="Optional Kubernetes context forwarded to kubectl and helm.",
    )
    parser.add_argument(
        "--now",
        dest="now_iso",
        default=None,
        help="Optional timezone-aware ISO-8601 UTC reference time for deterministic runs.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    exit_code, summary = reap_expired_namespaces(
        dry_run=args.dry_run,
        kube_context=args.kube_context,
        now_iso=args.now_iso,
    )
    print(json.dumps(summary))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
