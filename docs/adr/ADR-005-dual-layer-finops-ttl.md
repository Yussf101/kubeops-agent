# ADR-005: Dual-Layer FinOps TTL Enforcement & Budget Guardrail

**Status:** Accepted
**Date:** 2026-12-29

## Context

On a `$100` Azure for Students credit budget, forgotten demo namespaces or runaway cloud provisioning are the most common sources of unexpected spend. Relying solely on a local agent process's SQLite state means deployments can leak if the laptop or container is offline; relying solely on a scheduled cloud reaper leaves local `kind` demos and in-flight state out of sync.

## Decision

Enforce FinOps expiration and spend limits across **two independent TTL layers**, backed by a **hard infrastructure budget cap** and **deterministic resource limits**:

1. **Layer 1 — Agent-side SQLite TTL sweep (local + cloud sync):**
   - [agent/src/state_db.py](../../agent/src/state_db.py) records `ttl_hours` (default `2`, validated `1..72` in [guardrails.py](../../agent/src/guardrails.py)) and UTC ISO-8601 `expires_at` on every active row in `deployments`.
   - On every poll iteration, `TicketOrchestrator.sweep_expired_deployments()` in [agent/src/main.py](../../agent/src/main.py) calls `list_expired_deployments()`, triggers `self._runner.run_destroy(...)`, marks the row `destroyed`, logs `ttl_expired_destroyed` in `audit.jsonl`, and notifies the originating GitHub Issue.
   - Active app quota defaults to `MAX_ACTIVE_APPS=3` with `AUTO_EVICT_OLDEST` locked to `false` unless `ALLOW_UNSAFE_AUTO_EVICT=true` is explicitly set ([agent/src/config.py](../../agent/src/config.py)).
2. **Layer 2 — Cluster-side Kubernetes reaper (works when agent is offline):**
   - Every namespace created by [charts/inventory-app/templates/namespace.yaml](../../charts/inventory-app/templates/namespace.yaml) carries the label `kubeops.io/managed-by: kubeops-agent` and the annotation `kubeops.io/expires-at: "<YYYY-MM-DDTHH:MM:SSZ>"` (annotations are required because colons in ISO-8601 timestamps are illegal in Kubernetes labels, enforced by [policies/kubernetes.rego](../../policies/kubernetes.rego)).
   - [scripts/reap_expired_namespaces.py](../../scripts/reap_expired_namespaces.py) inspects only `kubeops.io/managed-by=kubeops-agent` namespaces starting with `app-`, explicitly skips protected system namespaces (`default`, `kube-system`, `kube-public`, `kube-node-lease`, `kube-flannel`, `calico-system`, `tigera-operator`), skips malformed/naive timestamps safely, and executes `helm uninstall` + `kubectl delete namespace` with `shell=False` and 120s timeouts.
   - [ttl-reaper.yml](../../.github/workflows/ttl-reaper.yml) runs hourly (`cron: "0 * * * *"`), checks `powerState.code` first so stopped/absent clusters exit cleanly at `$0` idle, temporarily authorizes and restores the runner IP on the AKS API server, and executes the reaper via the least-privilege `kubeops-agent-cd-oidc` identity.
3. **Subscription budget & cluster sizing guardrail:**
   - [infra/bootstrap/main.tf](../../infra/bootstrap/main.tf) deploys `azurerm_consumption_budget_subscription.student_guardrail` with `monthly_budget_amount` defaulting to `5` USD/month (validated `1..5` in [infra/bootstrap/variables.tf](../../infra/bootstrap/variables.tf)) and notifications at `50%` Actual, `80%` Actual, and `100%` Forecasted to `alert_emails` (`list(string)`).
   - [policies/terraform.rego](../../policies/terraform.rego) enforces `sku_tier == "Free"`, `node_count <= 1`, and budget `amount <= 5` on every HCL/plan check.

## Alternatives Considered

- **Agent-only TTL tracking:** Fails to clean up AKS namespaces when the local agent stops or crashes.
- **CronJob running inside AKS:** Consumes cluster memory on a single `Standard_B2s` node and requires granting in-cluster RBAC for namespace deletion; running the reaper externally via GitHub Actions OIDC keeps cluster RBAC minimal and handles absent/stopped clusters cleanly.
- **Higher default budget (`$100/mo`):** Only alerts after the entire student credit pool is exhausted; `$5/mo` provides early warning before meaningful spend occurs.

## Consequences & Trade-offs

- **Benefits:** Ephemeral workloads expire reliably even if the local agent goes offline, cluster idle state remains `$0/mo` when stopped/destroyed, and defense-in-depth policy checks block accidental oversized deployments or budgets.
- **Trade-offs:** Dual-layer reaping introduces eventual consistency between the cluster and local SQLite (if GitHub Actions reaps a namespace while the agent is offline, the agent's next destroy attempt must treat already-absent releases idempotently). Hourly GitHub cron timing means actual cloud deletion can trail `expires_at` by up to ~60 minutes.

## Verification

- `scripts/tests/test_reap_expired_namespaces.py` and `agent/tests/test_chatops_and_ttl.py` test timezone parsing, protected-namespace exclusion, malformed annotation skipping, dry-run behavior, and agent-side expiry sweeps.
- `conftest` validates the `<= 5` USD/month budget, `sku_tier == "Free"`, `node_count <= 1`, and `kubeops.io/expires-at` annotation placement in [scripts/security_gate.sh](../../scripts/security_gate.sh).
