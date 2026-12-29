# FinOps & Azure for Students Credit Protection

KubeOps Agent is engineered to run live demos on an **Azure for Students (`$100` credit)** subscription while staying at **~\$0/mo idle** and enforcing hard automated guardrails against accidental spend.

---

## 1. Day-0 Preflight (Read-Only)

Azure for Students subscriptions restrict allowed regions and 2-vCPU VM SKUs per account, and some academic tenants restrict Entra ID App Registrations. Run the read-only preflight script before provisioning anything:

```bash
bash scripts/azure_preflight.sh [optional-location]
```

The script checks:
1. Policy-allowed regions (`listOfAllowedLocations` or fallback region list)
2. Unrestricted 2-vCPU VM SKUs (`Standard_B2s`, `Standard_B2als_v2`, `Standard_B2ms`, `Standard_D2als_v6`, `Standard_D2s_v3`, `Standard_D2as_v5`)
3. Entra ID `allowedToCreateApps` permission & subscription RBAC roles (`Owner`, `User Access Administrator`, `Role Based Access Control Administrator`)

It masks all tenant/subscription/user IDs, performs zero write operations, and prints recommended `terraform.tfvars` values plus `PREFLIGHT_VERDICT=PASS` or `PREFLIGHT_VERDICT=USE_FALLBACK`.

---

## 2. Subscription Budget Guardrail (`$5/mo` Default)

Defined in `infra/bootstrap/main.tf` and `infra/bootstrap/variables.tf`:

- Resource: `azurerm_consumption_budget_subscription.student_guardrail` (`budget-kubeops-agent-monthly`)
- Default: `monthly_budget_amount = 5` (hard-validated range: **`1..5` USD/month**; also enforced by `policies/terraform.rego`)
- Alerts configured for `var.alert_emails` (`list(string)`):
  - **50% Actual** (`~$2.50`)
  - **80% Actual** (`~$4.00`)
  - **100% Forecasted** (`$5.00`)
- Secret/PII hygiene: `infra/bootstrap/terraform.tfvars.example` contains only `alert_emails = ["<YOUR_ALERT_EMAIL>"]`. Terraform validation rejects the placeholder and requires real email addresses in gitignored `terraform.tfvars`.

---

## 3. Persistent vs. Ephemeral Architecture & Cost Estimates

> All dollar figures below are **approximate retail estimates** for `francecentral` (USD, 730 h/month) and vary by Azure region, pricing updates, and tax. Always confirm actual consumption in Azure Cost Management.

| Layer | Resource Group | Key Resources | Idle Estimate (After `down`) | Active Estimate (Running) |
| --- | --- | --- | --- | --- |
| **Persistent (`infra/bootstrap/`)** | `rg-kubeops-bootstrap` | Storage Account (`Standard` `LRS`, `tfstate`), Key Vault (`standard`, soft delete 7d), Entra OIDC identities, `$5` subscription budget | **~\$0.01–\$0.05/mo** (KB-scale `tfstate` blob) | **~\$0.01–\$0.05/mo** |
| **Empty Target RG (`infra/bootstrap/`)** | `rg-kubeops-aks` | Pre-created empty resource group for RG-scoped OIDC | **\$0.00/mo** | Hosts ephemeral stack below |
| **Ephemeral (`infra/aks/`)** | `rg-kubeops-aks` | AKS Free Tier (`sku_tier = "Free"`, control plane \$0) + `1` × `Standard_B2s` node (`30 GiB` OS disk) + ACR `Basic` | **\$0.00/mo** (destroyed) | **~\$0.042/h** node + **~\$0.007/h** ACR (`~$0.049/h` baseline; **~\$0.10** for a 2h demo) |
| **Per-App Namespace** | Inside AKS | `app-<slug>` namespace (`ResourceQuota`, backend/frontend/postgres) | **\$0.00/mo** | **~\$0.005/h** accounting overhead (shared node) |
| **Public LoadBalancer** | AKS managed RG | Standard LoadBalancer IP when app Service is `LoadBalancer` | **\$0.00/mo** | Minor hourly public IP charge while active |

Constants tracked in `agent/src/audit.py` and `dashboard/app.py`:
- `AKS_NODE_HOURLY_USD = 0.042`
- `ACR_BASIC_HOURLY_USD = 0.007` (combined `AKS_BASE_HOURLY_USD = 0.049`)
- `NAMESPACE_OVERHEAD_HOURLY_USD = 0.005`
- `MONTHLY_BUDGET_USD = 5.0`
- Gemini 2.5 Flash estimate: `LLM_INPUT_USD_PER_1M = 0.15`, `LLM_OUTPUT_USD_PER_1M = 0.60`

Terraform locks `node_count = 1` in both `infra/aks/variables.tf` and `policies/terraform.rego` so multi-node scaling cannot happen accidentally.

---

## 4. Dual-Layer TTL Enforcement

Every deployed namespace carries a finite lifetime (`DEFAULT_TTL_HOURS=2`, valid integer range **`1..72`** hours enforced in `guardrails.py`, `charts/inventory-app/templates/_helpers.tpl`, `deploy.yml`, and `kind_demo.sh`).

### Layer 1 — Agent Control Plane Sweep
On every `poll_once()` cycle, `TicketOrchestrator.sweep_expired_deployments()` queries `StateDB.list_expired_deployments()` for `status = 'active' AND expires_at <= now`, triggers `runner.run_destroy()`, updates SQLite to `destroyed`, appends `ttl_expired_destroyed` to `audit.jsonl`, and posts a `[KubeOps-Agent]` comment on the originating issue.

### Layer 2 — Independent Hourly GitHub Actions Reaper
[`.github/workflows/ttl-reaper.yml`](../.github/workflows/ttl-reaper.yml) runs on cron `0 * * * *` (plus manual `workflow_dispatch` with optional `dry_run: true`):
1. Queries `az aks show --query "powerState.code"`. If the cluster is absent (`ResourceNotFound` / `ResourceGroupNotFound`) or not `Running`, it exits `0` immediately (`$0` idle) without installing tools or modifying firewall rules.
2. When running, temporarily authorizes the runner `/32` IP on AKS API allowlist and runs `python3 scripts/reap_expired_namespaces.py`.
3. **Safety guards in `reap_expired_namespaces.py`:**
   - Queries only namespaces labeled `kubeops.io/managed-by=kubeops-agent`.
   - Hard-protects system namespaces (`default`, `kube-system`, `kube-public`, `kube-node-lease`, `kube-flannel`, `calico-system`, `tigera-operator`).
   - Requires `app-` namespace prefix and valid slug regex (`^[a-z][a-z0-9-]{1,22}[a-z0-9]$`) on the derived release name.
   - Parses `kubeops.io/expires-at` annotation strictly as timezone-aware ISO-8601 UTC; skips missing, naive, or malformed values with a warning rather than guessing.
   - Runs `helm uninstall` + `kubectl delete namespace --ignore-not-found --wait=true` using `shell=False` and 120s timeout.
4. Restores original AKS authorized IP ranges in `if: always()`.

---

## 5. Quota & LLM Cost Controls

- **Active App Quota:** `MAX_ACTIVE_APPS=3` prevents unbounded namespace sprawl on the single `Standard_B2s` node. When full, new tickets receive `kubeops:waiting_quota` until a user destroys an app. `AUTO_EVICT_OLDEST` is locked off unless `ALLOW_UNSAFE_AUTO_EVICT=true`.
- **Per-Issue Circuit Breaker:** `MAX_LLM_CALLS_PER_TICKET=5` stops repeated extraction loops (`kubeops:circuit_open`).
- **SHA-256 Snapshot Caching:** Identical issue/comment content hashes hit the local SQLite cache (`cache_hits / checks_total`) and trigger **0 LLM calls**.
- **Zero-Token ChatOps:** `/help`, `/status`, `/health <app>`, and `/destroy <app>` bypass the LLM completely.

---

## 6. Lifecycle & Clean Teardown Verification

Use [`.github/workflows/infra-lifecycle.yml`](../.github/workflows/infra-lifecycle.yml) (`workflow_dispatch`):

- **`up`**: Runs `terraform plan` → `conftest` on `tfplan.json` (`policies/terraform.rego` + `policies/terraform_aks.rego`) → `terraform apply` for `infra/aks/` only.
- **`stop`**: Runs `az aks stop` to halt node compute billing between short sessions (ACR Basic and managed OS disks still incur small daily charges).
- **`start`**: Runs `az aks start` to resume a stopped cluster.
- **`down`**: Runs `terraform destroy` against `infra/aks/` only, keeping `rg-kubeops-bootstrap` intact for future demos.

After running `down`, verify zero billable ephemeral resources remain:

```bash
# Must return [] (empty JSON array)
az resource list --resource-group rg-kubeops-aks --output json

# Confirm only lightweight persistent bootstrap resources remain
az resource list --resource-group rg-kubeops-bootstrap --query "[].{name:name,type:type}" --output table
```

> Never store real `terraform.tfvars` or `backend.hcl` files in Git; both are excluded by `.gitignore`.
