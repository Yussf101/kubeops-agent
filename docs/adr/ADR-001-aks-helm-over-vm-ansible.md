# ADR-001: AKS + Helm Over Single-VM Provisioning

**Status:** Accepted
**Date:** 2026-12-29

## Context

The Inventory CRUD workload (`app/backend/`, `app/frontend/`, and PostgreSQL) needed a repeatable, multi-tenant deployment model with strict runtime isolation, automated rollback, and parity between local development and cloud execution. A legacy single-VM configuration-management model couples application releases to host OS state, complicates per-app teardown, and lacks native container network isolation or declarative policy enforcement.

## Decision

Deploy each application instance into its own Kubernetes namespace (`app-<slug>`) on Azure Kubernetes Service (AKS) Free Tier using a single hardened Helm chart ([charts/inventory-app/](../../charts/inventory-app/Chart.yaml)), with identical container images and manifests validated locally on `kind` via [scripts/kind_demo.sh](../../scripts/kind_demo.sh).

Key hardening controls encoded in the images and chart:

- **Non-root, read-only containers:** [app/backend/Dockerfile](../../app/backend/Dockerfile) uses a multi-stage `python:3.12-slim` build running as UID/GID `10001`; [app/frontend/Dockerfile](../../app/frontend/Dockerfile) uses `nginx/nginx-unprivileged:1.30-alpine` with `apk upgrade --no-cache` running as UID `101`; PostgreSQL (`postgres:16-alpine`) runs as UID/GID `70`.
- **Pod security baseline:** Every workload sets `automountServiceAccountToken: false`, `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, and `seccompProfile.type: RuntimeDefault`, using `emptyDir` mounts for `/tmp`, `/var/cache/nginx`, `/var/lib/postgresql/data`, and `/var/run/postgresql`.
- **Least-privilege networking:** [networkpolicy.yaml](../../charts/inventory-app/templates/networkpolicy.yaml) enforces `default-deny-all` ingress/egress per namespace, permitting only DNS egress to `kube-system` (UDP/TCP 53), `frontend -> backend:8000`, and `backend -> postgres:5432`. Internal Services remain `ClusterIP`.
- **Bounded capacity & safe failures:** [resourcequota.yaml](../../charts/inventory-app/templates/resourcequota.yaml) caps pods (`10`) and CPU/memory requests/limits per namespace (`2`/`2Gi` requests, `4`/`4Gi` limits). The `faultInjection` value switches the backend readiness probe to `/nonexistent-fault-probe` to verify targeted namespace rollback.
- **Policy-as-Code enforcement:** [policies/kubernetes.rego](../../policies/kubernetes.rego) rejects root containers, privilege escalation, added Linux capabilities, writable root filesystems, `:latest` or untagged images, missing resource bounds, public internal Services, and illegal TTL labels.

## Alternatives Considered

- **Single VM with imperative host configuration:** Simpler initial setup, but poor tenant isolation, no namespace-scoped `NetworkPolicy` or `ResourceQuota`, slow/fragile multi-app teardown, and drift between local Docker and cloud environments.
- **Azure Container Apps or App Service:** Lower Kubernetes operational overhead, but hides Calico `NetworkPolicy`, Helm templating, OPA/Rego admission checks, and local `kind` parity required by the platform design.

## Consequences & Trade-offs

- **Benefits:** Strong namespace isolation, deterministic uninstall/rollback (`helm uninstall` + `kubectl delete namespace`), local/cloud manifest parity, and automated shift-left validation via `helm lint`, `conftest`, and `trivy config`.
- **Trade-offs:** Higher conceptual complexity (Helm, RBAC, Calico `NetworkPolicy`, `emptyDir` mounts) and ephemeral database storage inside `emptyDir` (suitable for portfolio demos and short-lived TTL environments, not durable production databases without a PVC or managed PostgreSQL).

## Verification

- `helm lint` and `helm template ... | conftest test - --policy policies/kubernetes.rego` pass in [scripts/security_gate.sh](../../scripts/security_gate.sh).
- `trivy config charts/inventory-app --severity HIGH,CRITICAL --exit-code 1` gates chart misconfigurations.
- [scripts/kind_demo.sh](../../scripts/kind_demo.sh) validates live deployment, non-root execution, `SMOKE_CRUD_OK` end-to-end checks, and targeted rollback.
