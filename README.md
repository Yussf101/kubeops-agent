# KubeOps Agent

[![CI Gate](https://github.com/Yussf101/kubeops-agent/actions/workflows/ci-gate.yml/badge.svg)](https://github.com/Yussf101/kubeops-agent/actions/workflows/ci-gate.yml)

**Self-service Kubernetes & Cloud DevSecOps platform** that turns natural-language GitHub Issues (English or French) into policy-checked, namespace-isolated Helm deployments on Azure Kubernetes Service (AKS) or local `kind` clusters — backed by deterministic Python guardrails, keyless Azure OIDC, shift-left security gates, and FinOps auto-teardown.

---

## Origin & Evolution

KubeOps Agent evolved from **a hackathon prototype** in the context of HackShield Graduate Hackathon 2026 - SecDojo, originally built with Azure DevOps pipelines, mutable virtual machines, static secrets, and Ansible playbooks. It was re-architected solo into a production-grade Kubernetes and DevSecOps platform built on GitHub Actions with keyless Azure OIDC, Terraform-managed AKS Free Tier and ACR Basic, hardened Helm charts with Calico default-deny `NetworkPolicy`, a 10-stage blocking shift-left CI gate, an LLM-assisted control plane governed by deterministic guardrails, and dual-layer FinOps TTL teardown.

---

## Architecture

```mermaid
flowchart LR
    User["Authorized GitHub User (Issue / Comment)"] --> GH["GitHub Issues API (ALLOWED_ISSUE_AUTHORS)"]
    GH --> Agent["KubeOps Agent Control Plane (Python)"]
    Agent --> PII["Pre-LLM PII & Secret Redactor (agent/src/pii.py)"]
    PII --> LLM["OpenAI-Compatible LLM (temperature=0, JSON)"]
    LLM --> Guard["Deterministic Guardrails & Pydantic (agent/src/guardrails.py)"]
    Guard --> State["SQLite State + SHA-256 audit.jsonl"]
    State --> Dash["Read-Only Mission Control (127.0.0.1:8088)"]
    Guard --> Runner["Pipeline Runner (github / kind / mock)"]
    Runner -->|"kind mode"| Kind["Local kind Cluster (scripts/kind_demo.sh)"]
    Runner -->|"github mode"| GHA["GitHub Actions (deploy.yml via Azure OIDC)"]
    GHA --> ACR["ACR Basic (Trivy HIGH/CRITICAL Gate)"]
    GHA --> AKS["AKS Free Tier (app-{slug} Namespace, Calico)"]
    Reaper["Hourly TTL Reaper (ttl-reaper.yml)"] --> AKS
```

---

## Platform Highlights

| Capability | Implementation |
| --- | --- |
| **Compute & Registry** | AKS Free Tier (`sku_tier = "Free"`, 1x `Standard_B2s` node, `azure` CNI + Calico `NetworkPolicy`) and ACR Basic (`admin_enabled = false`) |
| **Workload Packaging** | Hardened Helm chart (`charts/inventory-app/`) isolating every app in `app-<slug>` with `ResourceQuota`, `Secret`, and default-deny `NetworkPolicy` |
| **Keyless Cloud Auth** | Two least-privilege Entra ID OIDC identities (`kubeops-agent-infra-oidc` and `kubeops-agent-cd-oidc`) — zero static `ARM_CLIENT_SECRET` |
| **Remote State Hardening** | RBAC-only Azure Storage remote `tfstate` (`use_azuread_auth = true`, `shared_access_key_enabled = false`, `TLS1_2`, versioning, `Deny` firewall) |
| **Shift-Left Security** | 10-stage local & CI blocking gate: Gitleaks, `pip-audit`, Bandit, Ruff, Hadolint, ShellCheck, pytest, Helm lint, OPA/Conftest, and Trivy |
| **AI Control Plane** | Strict JSON extraction (`temperature=0`, EN/FR) with pre-LLM PII redaction, Pydantic validation, and deterministic authorization |
| **Tamper-Evident Audit** | Append-only SHA-256 hash-chained `agent/data/audit.jsonl` with fail-closed integrity verification (`--verify`) |
| **FinOps Guardrails** | `$5/mo` default subscription budget (`alert_emails`), `MAX_ACTIVE_APPS=3`, 0-token ChatOps, and dual-layer TTL auto-teardown (`2h` default, `1..72h`) |
| **Local `$0` Mode** | Full offline-capable local workflow using hardened Docker Compose and `kind` (`scripts/kind_demo.sh`) |

---

## OWASP Top 10 for LLM Applications Defense Mapping

| OWASP Risk | Control Implemented | Source Location |
| --- | --- | --- |
| **LLM01: Prompt Injection** | Untrusted input wrapped in `<ticket_content>` delimiters; regex blocklist for EN/FR injection phrases (`ignore ... instructions`, `oublie ... instructions`, `system prompt`, `rm -rf`, `/etc/passwd`, `.env`, secret env names); `injection_suspected` flag; strict allowlist validation of every parameter; shell-metacharacter blocker | `agent/src/llm_client.py`, `agent/src/guardrails.py` |
| **LLM02: Sensitive Information Disclosure** | Pre-LLM `redact_pii()` scrubs PEM private keys, GitHub tokens, AWS keys (`AKIA...`), API keys (`sk-...`, `AIza...`, `Bearer ...`), emails, and IPv4 addresses before outbound API calls; `SecretRedactingFilter` scrubs tokens from logs and tracebacks; `repr=False` on secret settings fields | `agent/src/pii.py`, `agent/src/security.py`, `agent/src/config.py` |
| **LLM04 / LLM10: Unbounded Consumption** | SHA-256 snapshot cache skips redundant LLM calls; `MAX_LLM_CALLS_PER_TICKET=5` circuit breaker; `max_tokens=350`; 0-token deterministic ChatOps (`/help`, `/status`, `/health`, `/destroy`); `ALLOWED_ISSUE_AUTHORS` drops unauthorized issues/comments before LLM invocation | `agent/src/state_db.py`, `agent/src/main.py`, `agent/src/chatops.py`, `agent/src/github_client.py` |
| **LLM06: Excessive Agency** | LLM outputs structured JSON parameters only — never shell commands or workflow YAML. Deterministic Python code validates every slug, region, team, environment, TTL (`1..72`), and quota (`MAX_ACTIVE_APPS=3`). `AUTO_EVICT_OLDEST` is locked off unless `ALLOW_UNSAFE_AUTO_EVICT=true`. Destructive actions use `validate_destroy_target()` and target strictly `app-<slug>` | `agent/src/guardrails.py`, `agent/src/config.py`, `agent/src/pipeline_runner.py` |

See [docs/SECURITY.md](docs/SECURITY.md) for the full threat model and defense matrix.

---

## Shift-Left CI Blocking Gates

Every check runs with **zero bypasses** (no `# nosec`, `.trivyignore`, `.gitleaksignore`, `# shellcheck disable`, `continue-on-error: true`, or `--exit-code 0`). Binary tools in [`.github/workflows/ci-gate.yml`](.github/workflows/ci-gate.yml) are downloaded over HTTPS and verified against pinned SHA-256 checksums.

| Stage | Tool & Pinned Version | Scope & Enforcement |
| --- | --- | --- |
| 1. Secret Scan | `gitleaks` `8.30.1` | Full working-tree scan using `.gitleaks.toml` (redacted output) |
| 2. File & Pattern Hygiene | `python3` inline check + `scripts/audit_debrand.sh` | Blocks forbidden files (`.env`, `*.tfstate*`, `*.pem`, `*.key`, `backend.hcl`, `*.tfvars`), leaked key patterns, migration leftovers, unredacted emails/UUIDs, and broken relative Markdown links |
| 3. Override Guard | `find` check | Fails if any `*.auto.tfvars` file exists |
| 4. Python SCA | `pip-audit` `2.10.1` | Audits `app/backend/requirements.txt`, `agent/requirements.txt`, and `dashboard/requirements.txt` |
| 5. Python SAST | `bandit` `1.9.4` (`-ll`) | Scans `app/backend/app`, `agent/src`, `dashboard`, and `scripts/reap_expired_namespaces.py` |
| 6. Python Lint | `ruff` `0.17.8` (`--no-cache`) | Lints `app/backend`, `charts/tests`, `agent`, `dashboard`, and `scripts` |
| 7. Dockerfile Lint | `hadolint/hadolint:v2.14.0-alpine` | Lints `app/backend/Dockerfile` and `app/frontend/Dockerfile` (`--entrypoint hadolint`) |
| 8. Shell Lint | `shellcheck` `v0.12.0` | Lints all `scripts/*.sh` scripts |
| 9. Unit & Policy Tests | `pytest` `9.2.0` + `conftest` `0.71.1` | Runs tests under `app/backend/tests`, `charts/tests`, `agent/tests`, `dashboard/tests`, `scripts/tests`, and `policies/tests` |
| 10. Helm, OPA & IaC Config | `helm` `v4.3.3`, `conftest` `0.71.1`, `trivy` `0.77.0`, `terraform` `1.17.3` | Lints Helm chart, validates rendered K8s manifests against `policies/kubernetes.rego`, runs `terraform fmt -check` + `validate`, tests HCL against `policies/terraform.rego` and `policies/terraform_aks.rego`, runs `trivy config --severity HIGH,CRITICAL --exit-code 1` |
| Container Job | `docker` + `trivy` `0.77.0` | Builds backend & frontend images, asserts non-root UIDs (`10001` / `101`), fails on fixable `HIGH`/`CRITICAL` CVEs (`--ignore-unfixed --exit-code 1`) |

In addition, `deploy.yml` and `ttl-reaper.yml` pin `kubectl` `v1.38.0` with SHA-256 verification.

---

## Live Proof & Demo Artifacts

- **CI Gate:** [`.github/workflows/ci-gate.yml`](.github/workflows/ci-gate.yml) — runs on every push/PR to `main` and manual dispatch.
- **Application Deploy / Destroy & Rollback:** [`.github/workflows/deploy.yml`](.github/workflows/deploy.yml) — OIDC build, Trivy scan, ACR push, temporary runner `/32` AKS API authorization, Helm install, `smoke_crud.sh`, targeted namespace rollback on failure, and `deploy-output.json` artifact upload.
- **Ephemeral AKS Lifecycle:** [`.github/workflows/infra-lifecycle.yml`](.github/workflows/infra-lifecycle.yml) — manual `up` / `stop` / `start` / `down` against `infra/aks/` only (never touches `infra/bootstrap/`).
- **Hourly TTL Reaper:** [`.github/workflows/ttl-reaper.yml`](.github/workflows/ttl-reaper.yml) — hourly cron (`0 * * * *`) with `$0` idle short-circuit when AKS is stopped or absent.
- **Reproducible Local Demo:** [docs/LOCAL-DEMO.md](docs/LOCAL-DEMO.md) — complete `$0` walkthrough for Docker Compose, `kind`, fault-injection rollback, agent control plane, and Mission Control dashboard.

> Redacted portfolio screenshots of live Azure runs, AKS deployments, and the Mission Control dashboard will be added after live cloud deployment.

---

## `$0` Local Quickstart

Run everything locally without spending Azure credits (full walkthrough in [docs/LOCAL-DEMO.md](docs/LOCAL-DEMO.md)):

```bash
# 1. Verify local toolchain
bash scripts/preflight_local.sh

# 2. Run all 10 blocking security & test gates
bash scripts/security_gate.sh

# 3. Run hardened Docker Compose stack & verify full CRUD lifecycle
docker compose up -d --build
bash scripts/smoke_crud.sh http://127.0.0.1:8080
docker compose down -v

# 4. Run local kind cluster demo (healthy deploy + targeted fault-injection rollback)
bash scripts/kind_demo.sh up
bash scripts/kind_demo.sh deploy demo-ok 2 dev false
bash scripts/kind_demo.sh deploy demo-fail 2 dev true   # triggers targeted rollback only
bash scripts/kind_demo.sh destroy demo-ok
bash scripts/kind_demo.sh down

# 5. Run the agent control plane (mock mode default; see agent/.env.example)
cp agent/.env.example agent/.env
# Replace <YOUR_GITHUB_TOKEN> before --once (and <YOUR_GEMINI_API_KEY>, or set
# OPENAI_BASE_URL=http://127.0.0.1:11434/v1 with a blank key for local Ollama).
# Leaving placeholders causes HTTP 401; --stats works immediately without tokens.
python3 -m agent.src.main --env-file agent/.env --stats
python3 -m agent.src.main --env-file agent/.env --once

# 6. Launch the strictly read-only Mission Control dashboard on loopback
python3 -m dashboard.app
# Open http://127.0.0.1:8088
```

---

## Documentation & Architecture Decision Records

| Document | Purpose |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Component boundaries, trust zones, deploy/rollback/TTL flows, repo layout, migration table |
| [docs/SECURITY.md](docs/SECURITY.md) | Threat model, OWASP LLM controls, CI gates, container/K8s/Azure hardening, audit chain |
| [docs/LOCAL-DEMO.md](docs/LOCAL-DEMO.md) | Step-by-step `$0` local reproduction guide (Compose, `kind`, agent, dashboard) |
| [docs/FINOPS.md](docs/FINOPS.md) | `$5/mo` Azure for Students guardrail, cost estimates, dual-layer TTL, teardown verification |
| [ADR-001](docs/adr/ADR-001-aks-helm-over-vm-ansible.md) | AKS + Helm over VM + Ansible |
| [ADR-002](docs/adr/ADR-002-persistent-bootstrap-ephemeral-aks.md) | Persistent `infra/bootstrap/` vs. ephemeral `infra/aks/` |
| [ADR-003](docs/adr/ADR-003-oidc-keyless-auth.md) | Keyless Azure OIDC federated identities |
| [ADR-004](docs/adr/ADR-004-deterministic-guardrails-pii-redaction.md) | Deterministic guardrails & pre-LLM PII redaction |
| [ADR-005](docs/adr/ADR-005-dual-layer-finops-ttl.md) | Dual-layer FinOps TTL enforcement |

---

## Honest Limitations & Trade-Offs

- **Single-node AKS Free Tier (`node_count = 1`):** Locked by Terraform validation and OPA policy for Azure for Students FinOps. No multi-zone HA or node autoscaling by design.
- **Single-instance SQLite state (`agent/data/agent_state.db`):** Kept local and intentionally simple for a single control-plane operator process; not suitable for horizontally scaled multi-replica agents.
- **Manual approval for destructive/cloud actions:** `fault_injection`, `infra-lifecycle.yml` (`up`/`stop`/`start`/`down`), and Azure deployment steps are intentionally manual `workflow_dispatch` actions rather than unattended push triggers.
- **Ephemeral in-cluster PostgreSQL:** Application namespaces use `emptyDir` storage so namespace deletion is instant and leaves zero orphaned managed disks. Production persistence would require Managed PostgreSQL or PVCs with backups.
- **No Prometheus/Grafana stack or service mesh:** Omitted deliberately to keep the 1-node `Standard_B2s` cluster within budget and memory headroom; health checks, read-only dashboard probes, and SHA-256 audit logs provide lightweight observability.
- **CORS wildcard inside Helm template:** `charts/inventory-app/templates/backend.yaml` currently sets `ALLOWED_ORIGINS: "*"` for dynamic `LoadBalancer` / ephemeral `NodePort` origins (whereas `docker-compose.yml` restricts origins to `http://127.0.0.1:8080,http://localhost:8080`). Restrict this to explicit origins when fronted by a fixed domain/Ingress.
