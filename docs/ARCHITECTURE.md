# Architecture

KubeOps Agent separates **untrusted natural-language input**, **probabilistic parameter extraction**, **deterministic policy enforcement**, **cloud/cluster execution**, and **read-only observability** across strict trust boundaries.

---

## System Overview & Trust Boundaries

```mermaid
flowchart TB
    subgraph T1["Trust Zone 1: Untrusted External Input"]
        Issue["GitHub Issue & Comments (EN / FR)"]
    end

    subgraph T2["Trust Zone 2: Local Control Plane (Operator Host)"]
        Auth["Author Allowlist Filter (github_client.py)"]
        PII["PII & Secret Redactor (pii.py)"]
        LLM["OpenAI-Compatible LLM (temperature=0)"]
        Guard["Guardrails & Pydantic (guardrails.py / models.py)"]
        DB["SQLite StateDB (agent/data/agent_state.db)"]
        Audit["SHA-256 Hash-Chained Audit (agent/data/audit.jsonl)"]
        Dash["Read-Only Dashboard (127.0.0.1:8088, ?mode=ro)"]
    end

    subgraph T3["Trust Zone 3: CI/CD Execution (GitHub Actions)"]
        CI["ci-gate.yml (10 Blocking Gates)"]
        Deploy["deploy.yml (kubeops-agent-cd-oidc)"]
        Infra["infra-lifecycle.yml (kubeops-agent-infra-oidc)"]
        Reaper["ttl-reaper.yml (Hourly Cron, CD OIDC)"]
    end

    subgraph T4["Trust Zone 4: Azure Cloud"]
        Boot["rg-kubeops-bootstrap (Persistent: tfstate + Key Vault + Budget + OIDC)"]
        AKS["rg-kubeops-aks (Ephemeral: AKS Free Tier + ACR Basic)"]
        NS["app-{slug} Namespace (Calico Default-Deny + ResourceQuota)"]
    end

    Issue --> Auth
    Auth -->|"Allowlisted only"| PII
    PII -->|"Redacted text"| LLM
    LLM -->|"JSON only"| Guard
    Guard --> DB
    Guard --> Audit
    DB -.->|"Read-only URI"| Dash
    Audit -.->|"Verify chain"| Dash
    Guard -->|"github mode"| Deploy
    Deploy --> ACR_Step["Trivy Scan & ACR Push"] --> AKS --> NS
    Infra --> Boot
    Infra --> AKS
    Reaper --> NS
```

### Core Components

| Component | Entrypoint / Path | Responsibility |
| --- | --- | --- |
| **Control Plane Agent** | `python3 -m agent.src.main` | Polls GitHub Issues, filters authors, caches snapshots by SHA-256 hash, dispatches 0-token ChatOps or LLM extraction, validates deterministically, triggers runner, sweeps expired TTLs |
| **GitHub Client** | `agent/src/github_client.py` | Enforces `ALLOWED_ISSUE_AUTHORS` on both issue creators and commenters; ignores bot comments; manages `kubeops:*` labels |
| **PII & Secret Redactor** | `agent/src/pii.py` | Scrubs PEM keys, GitHub tokens, AWS keys, API keys, emails, and IPv4 addresses prior to outbound LLM calls |
| **LLM Client** | `agent/src/llm_client.py` | Sends `<ticket_content>` wrapped prompts (`temperature=0.0`, `max_tokens=350`) to any OpenAI-compatible endpoint (default: Gemini 2.5 Flash; supports Groq, DeepSeek, or local loopback Ollama) |
| **Guardrails Engine** | `agent/src/guardrails.py` | Blocks prompt injection patterns and shell hazards; normalizes EN/FR region & environment aliases; validates `app_name` (`3..24` chars), `team`, `region`, and `ttl_hours` (`1..72`) |
| **ChatOps Parser** | `agent/src/chatops.py` | Parses `/help`, `/status`, `/health <app>`, and `/destroy <app>` deterministically with **0 LLM tokens** |
| **Pipeline Runners** | `agent/src/pipeline_runner.py` | Pluggable backends: `MockPipelineRunner`, `KindLocalRunner` (`scripts/kind_demo.sh`), and `GitHubActionsRunner` (`deploy.yml` + artifact validation) |
| **State & Audit** | `agent/src/state_db.py`, `agent/src/audit.py` | Persists ticket hashes, token usage, active deployments, TTL expiration, and SHA-256 hash-chained `audit.jsonl` |
| **Mission Control Dashboard** | `python3 -m dashboard.app` | Loopback-only (`127.0.0.1:8088`), GET-only FastAPI UI reading SQLite with `?mode=ro` + `PRAGMA query_only = ON`, verifying `audit.jsonl` integrity |
| **Workload App** | `app/backend/`, `app/frontend/` | FastAPI + PostgreSQL 16 Inventory CRUD API (`UID 10001`, port `8000`) and unprivileged Nginx static frontend (`UID 101`, port `8080`) |
| **Helm Chart** | `charts/inventory-app/` | Deploys isolated `app-<slug>` namespace with `ResourceQuota`, `Secret`, 3 hardened Deployments, and 5 Calico `NetworkPolicy` objects |
| **OPA Policies** | `policies/` | Rego v1 policies enforcing K8s security (`kubernetes.rego`), Terraform hardening (`terraform.rego`), and bootstrap/AKS boundary (`terraform_aks.rego`) |
| **Terraform Stacks** | `infra/bootstrap/`, `infra/aks/` | Splits persistent foundation resources from disposable AKS/ACR compute |
| **TTL Namespace Reaper** | `scripts/reap_expired_namespaces.py` | Independent safety-net reaper invoked hourly by `ttl-reaper.yml` using `kubeops.io/expires-at` annotations |

---

## Key Data Flows

### 1. Issue-to-AKS Deploy & Targeted Rollback Flow

```mermaid
sequenceDiagram
    actor Dev as Authorized User
    participant GH as GitHub Issues
    participant Ag as KubeOps Agent
    participant LLM as LLM Endpoint
    participant GHA as GitHub Actions (deploy.yml)
    participant AKS as AKS (app-{slug})

    Dev->>GH: Open Issue (EN or FR)
    Ag->>GH: Poll open issues & comments
    GH-->>Ag: Snapshot (filtered by ALLOWED_ISSUE_AUTHORS)
    Ag->>Ag: SHA-256 cache check & circuit breaker check
    Ag->>LLM: Redacted ticket_content (temperature=0)
    LLM-->>Ag: Strict JSON extraction
    Ag->>Ag: Pydantic + deterministic guardrails & quota check
    Ag->>GHA: workflow_dispatch (action=deploy, app_name, team, env, ttl_hours)
    GHA->>GHA: Validate inputs, Azure OIDC login, build, Trivy scan, ACR push
    GHA->>AKS: Temp /32 API IP allowlist, apply Namespace + Helm upgrade --wait
    alt Healthy deploy + SMOKE_CRUD_OK
        GHA-->>Ag: deploy-output.json (status=success, front_url, api_url)
        Ag->>Ag: Live HTTP healthcheck + record SQLite TTL + append audit.jsonl
        Ag->>GH: Post [KubeOps-Agent] summary & FRONT_URL/API_URL
    else Readiness / smoke failure (e.g., fault_injection=true)
        GHA->>AKS: Targeted helm uninstall + delete namespace app-{slug} only
        GHA-->>Ag: deploy-output.json (status=rolled_back) + ROLLED_BACK
        Ag->>Ag: Append pipeline_rolled_back + mark ticket rolled_back
        Ag->>GH: Post [KubeOps-Agent] rollback notice (siblings untouched)
    end
    GHA->>AKS: Restore original API server authorized_ip_ranges (if: always())
```

### 2. Targeted `fault_injection` Rollback & Sibling Isolation

When `fault_injection=true` is passed manually (via `deploy.yml` or `scripts/kind_demo.sh deploy <slug> <ttl> <env> true`), `charts/inventory-app/templates/backend.yaml` switches the backend readiness probe path from `/health` to `/nonexistent-fault-probe`. `helm upgrade --install --wait` times out, the `on_exit` trap executes `helm uninstall <slug> -n app-<slug>` followed by `kubectl delete namespace app-<slug> --ignore-not-found --wait=true`, and emits `ROLLED_BACK`. Sibling namespaces (`app-<other>`) remain completely unaffected because every resource is namespace-scoped and Helm release state lives inside `app-<slug>`.

### 3. Zero-Token ChatOps (`/destroy`, `/status`, `/health`, `/help`)

Before touching the LLM, `TicketOrchestrator.process_issue()` calls `parse_chatops_command(snapshot)`. If the latest human comment (or body/title) matches `/(help|status|health|destroy)`:
- `/help` prints required/optional fields and ChatOps syntax.
- `/status` reads SQLite + `verify_integrity(audit.jsonl)` and replies with quota, active namespaces, FinOps burn, SHA-256 cache hit rate, and audit status.
- `/health <app>` calls `verify_deployed_endpoints(..., retries=1)`, which performs a single-attempt HTTP `GET /` and `GET /health` probe (two requests) against the recorded endpoints (after checking `contains_shell_hazard()` and `slugify_app_name()`).
- `/destroy <app>` passes the argument through `validate_destroy_target()` before invoking `runner.run_destroy()`, releasing the quota slot and marking `destroyed` in SQLite.

All four commands consume **0 LLM tokens**.

### 4. Dual-Layer FinOps TTL Reaper

1. **Layer 1 — Agent Control Plane (`agent/src/main.py`):** Every `poll_once()` calls `sweep_expired_deployments()`, querying `deployments WHERE status = 'active' AND expires_at <= now`. Expired apps are destroyed via the active pipeline runner, marked `destroyed` in SQLite, logged as `ttl_expired_destroyed`, and announced on their GitHub issue.
2. **Layer 2 — Independent Hourly GitHub Actions Reaper (`ttl-reaper.yml` + `scripts/reap_expired_namespaces.py`):** Runs every hour (`0 * * * *`) using `kubeops-agent-cd-oidc`. First checks `powerState.code`; if AKS is absent or stopped, it exits `0` cleanly (`$0` idle). When running, it temporarily authorizes the runner `/32` IP, lists namespaces labeled `kubeops.io/managed-by=kubeops-agent`, skips protected system namespaces, non-`app-*` names, missing/naive/malformed `kubeops.io/expires-at` annotations, and invalid release names, then runs `helm uninstall` + `kubectl delete namespace` strictly on expired releases.

---

## Repository Layout

```text
kubeops-agent/
├── .github/workflows/
│   ├── ci-gate.yml               # 10-stage blocking security gate + Terraform + container scan
│   ├── deploy.yml                # OIDC build/scan/push/deploy/rollback/destroy workflow
│   ├── infra-lifecycle.yml       # Ephemeral AKS up/stop/start/down lifecycle workflow
│   └── ttl-reaper.yml            # Hourly FinOps namespace reaper workflow
├── agent/
│   ├── .env.example              # Agent configuration template (safe placeholders)
│   ├── requirements.txt          # Agent Python dependencies
│   ├── src/                      # Control plane, guardrails, PII redaction, runners, audit
│   └── tests/                    # Unit tests for guardrails, PII, audit chain, runners, ChatOps
├── app/
│   ├── backend/                  # FastAPI + PostgreSQL 16 CRUD API (UID 10001, port 8000)
│   └── frontend/                 # Unprivileged Nginx static UI (UID 101, port 8080)
├── charts/
│   ├── inventory-app/            # Hardened multi-tenant namespace Helm chart
│   └── tests/                    # Helm chart rendering & security assertion tests
├── dashboard/
│   ├── app.py                    # Loopback-only, read-only FastAPI Mission Control backend
│   ├── static/index.html         # Single-page observability UI
│   ├── requirements.txt          # Dashboard Python dependencies
│   └── tests/                    # Read-only isolation, CSP, audit chain, SSRF tests
├── docs/
│   ├── ARCHITECTURE.md           # System overview, flows, repo layout, evolution
│   ├── SECURITY.md               # Threat model, OWASP LLM, CI/K8s/Azure hardening
│   ├── LOCAL-DEMO.md             # Reproducible $0 local walkthrough
│   ├── FINOPS.md                 # Budget, TTL, cost estimates, teardown verification
│   └── adr/                      # Architecture Decision Records (ADR-001..ADR-005)
├── infra/
│   ├── bootstrap/                # Persistent RG, RBAC tfstate, Key Vault, OIDC IDs, $5 budget
│   └── aks/                      # Ephemeral AKS Free Tier, ACR Basic, AcrPull role
├── policies/
│   ├── kubernetes.rego           # OPA/Conftest policies for rendered K8s manifests
│   ├── terraform.rego            # OPA/Conftest policies for Terraform HCL & tfplan.json
│   ├── terraform_aks.rego        # Enforces Key Vault stays out of infra/aks/
│   └── tests/                    # Rego unit tests (conftest verify)
├── scripts/
│   ├── audit_debrand.sh          # De-branding, hygiene, and Markdown link audit script
│   ├── preflight_local.sh        # Local CLI toolchain & Docker daemon check
│   ├── security_gate.sh          # 10-stage local/CI blocking security gate
│   ├── smoke_crud.sh             # End-to-end /health + POST/GET/PUT/DELETE/404 test
│   ├── kind_demo.sh              # Local kind cluster up/deploy/destroy/down driver
│   ├── azure_preflight.sh        # Read-only Day-0 Azure region/SKU/Entra/RBAC check
│   ├── reap_expired_namespaces.py# Independent FinOps TTL reaper script
│   ├── install_wsl_toolchain.sh  # Optional WSL toolchain installer helper
│   └── tests/                    # Unit tests for TTL reaper safety guards
├── docker-compose.yml            # Hardened local stack (127.0.0.1:8080)
└── .gitleaks.toml                # Gitleaks secret scanning configuration
```

---

## Migration Evolution

| Layer | Hackathon Prototype | KubeOps Agent (Re-Architected) |
| --- | --- | --- |
| **CI/CD Platform** | Azure DevOps Pipelines | GitHub Actions with SHA-256-pinned tools & 10 blocking gates |
| **Cloud Auth** | Static secrets / PATs | Keyless Azure OIDC (`kubeops-agent-infra-oidc`, `kubeops-agent-cd-oidc`) |
| **Compute Target** | Mutable Azure VMs | Ephemeral AKS Free Tier (`1x Standard_B2s`, Calico `NetworkPolicy`) |
| **Configuration & Packaging** | Ansible playbooks | Hardened multi-stage containers + Helm chart (`charts/inventory-app/`) |
| **Tenant Isolation** | Shared VM environment | Per-app `app-<slug>` namespace, `ResourceQuota`, default-deny `NetworkPolicy` |
| **IaC State & Boundaries** | Single monolithic state | Split persistent `infra/bootstrap/` & ephemeral `infra/aks/`, RBAC `tfstate` |
| **Policy Enforcement** | Manual review | OPA/Conftest (HCL + `tfplan.json` + Helm manifests) + Trivy + Hadolint |
| **AI Safety & FinOps** | Basic prompt parsing | Pre-LLM `redact_pii()`, deterministic guardrails, SHA-256 audit chain, `$5/mo` budget, dual-layer TTL |

Related ADRs: [ADR-001](adr/ADR-001-aks-helm-over-vm-ansible.md), [ADR-002](adr/ADR-002-persistent-bootstrap-ephemeral-aks.md), [ADR-003](adr/ADR-003-oidc-keyless-auth.md), [ADR-004](adr/ADR-004-deterministic-guardrails-pii-redaction.md), [ADR-005](adr/ADR-005-dual-layer-finops-ttl.md).
