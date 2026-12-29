# Security Architecture & Threat Model

KubeOps Agent enforces defense-in-depth across four layers: **AI control plane**, **software supply chain & CI**, **containers & Kubernetes**, and **Azure cloud identity & state**. All security gates fail closed with zero bypasses.

---

## Threat Model

| Asset | Threat Actor | Attack Vector | Mitigations | Residual Risk |
| --- | --- | --- | --- | --- |
| **AKS Cluster & GitHub Actions** | External user on public repo | Malicious GitHub issue or comment triggering deployments | `ALLOWED_ISSUE_AUTHORS` enforced on **both** issue creators and commenters (`github_client.py`); unauthorized entries dropped and audited before LLM call | Compromised allowlisted GitHub account (mitigated by GitHub MFA & branch/environment protection) |
| **Control Plane & Runners** | Malicious / crafted ticket text | Prompt injection (EN/FR) or command injection (`;`, `\|`, `` ` ``, `$()`, `..`) | `<ticket_content>` delimiters, regex blocklist, `injection_suspected` flag, Pydantic schema, `subprocess.run(shell=False)`, slug regex `^[a-z][a-z0-9-]{1,22}[a-z0-9]$` | Novel semantic injection phrasing (bounded by deterministic allowlists — LLM never emits shell commands) |
| **Credentials & PII** | Third-party LLM provider / log readers | Secrets or emails leaked in ticket text or exception tracebacks | Pre-LLM `redact_pii()` (`pii.py`), `SecretRedactingFilter` on root/agent loggers (`security.py`), `repr=False` on secrets, `0600` POSIX permissions on `audit.jsonl` and temp secret value files | Free-form non-patterned sensitive data pasted by an operator |
| **Cloud Infrastructure & State** | Compromised workflow / lateral movement | Over-privileged CI credentials, static `ARM_CLIENT_SECRET`, public `tfstate` | Split OIDC identities (`kubeops-agent-infra-oidc` vs. `kubeops-agent-cd-oidc`), RBAC-only `tfstate` (`shared_access_key_enabled=false`, `Deny` firewall, ephemeral runner `/32`), Key Vault purge protection | Temporary runner `/32` window during active CI jobs (removed in `if: always()` step) |
| **Sibling App Namespaces** | Faulty or compromised app pod | Cross-namespace lateral movement, resource exhaustion, cascading rollback | Calico default-deny `NetworkPolicy`, explicit per-component ingress/egress rules, `ResourceQuota`, `automountServiceAccountToken: false`, targeted namespace-only rollback | Single shared AKS node kernel (no VM/gVisor sandbox per pod on Free Tier) |
| **Audit Trail** | Local attacker / accidental edit | Tampering or truncation of deployment history | Sequential SHA-256 hash chain (`prev_hash` → `entry_hash`) verified fail-closed by `agent/src/audit.py --verify`, `/status`, and dashboard | Rewriting entire file from genesis without external immutable log shipping |
| **Mission Control Dashboard** | Local browser / malicious script | State mutation, XSS, clickjacking, SSRF | Loopback-only (`127.0.0.1:8088`), GET routes only, SQLite `?mode=ro` + `PRAGMA query_only = ON`, no `.env` loading, strict CSP, `X-Frame-Options: DENY`, probes only URLs stored in SQLite (`follow_redirects=False`, 3s timeout) | Unauthenticated local host users can view read-only metrics on loopback |
| **Azure Credits (`$100`)** | Forgotten deployment / runaway polling | Idle cluster burn or LLM API loop | `$5/mo` budget alerts, `node_count = 1`, `MAX_ACTIVE_APPS=3`, `MAX_LLM_CALLS_PER_TICKET=5`, SHA-256 cache, dual-layer TTL reaper (`1..72h`) | Manual operator forgets to run `infra-lifecycle.yml` `down` after testing (mitigated by `$5/mo` budget email alerts) |

---

## OWASP Top 10 for LLM Applications Defense Matrix

| Risk | Exact Controls & Rules | Files |
| --- | --- | --- |
| **LLM01: Prompt Injection** | `SYSTEM_PROMPT` isolates untrusted text inside `<ticket_content>...</ticket_content>` with `temperature=0.0`. `contains_security_hazard()` checks `extraction.injection_suspected`, regex `_INJECTION_PATTERNS` (`ignore ... instructions`, `oublie ... instructions`, `system prompt`, `rm -rf`, `/etc/passwd`, `.env`, `GITHUB_TOKEN`, `OPENAI_API_KEY`, `ARM_CLIENT_SECRET`), and `_SHELL_HAZARD_RE` (blocks `;`, `&`, `\|`, `` ` ``, `$`, `<`, `>`, `\`, `/`, `..`, `$(`, `\r`, `\n`) on every extracted field. | `agent/src/llm_client.py`, `agent/src/guardrails.py` |
| **LLM02: Sensitive Information Disclosure** | `redact_pii()` runs **before** every outbound LLM request and scrubs 6 categories: `pem_private_key`, `github_token` (`gh[pousr]_...`, `github_pat_...`), `aws_access_key` (`AKIA...`), `api_key` (`sk-...`, `AIza...`, `Bearer ...`), `email`, and `ipv4`. Matched category names (never raw values) are written to `audit.jsonl` as `pii_redacted`. `SecretRedactingFilter` scrubs `GITHUB_TOKEN` and `OPENAI_API_KEY` from logs and tracebacks. | `agent/src/pii.py`, `agent/src/security.py`, `agent/src/main.py` |
| **LLM04 / LLM10: Unbounded Consumption** | SHA-256 snapshot cache (`TicketSnapshot.content_hash()`) skips identical terminal tickets; `MAX_LLM_CALLS_PER_TICKET=5` trips `circuit_open`; `max_tokens=350`; ChatOps (`/help`, `/status`, `/health`, `/destroy`) consumes 0 LLM tokens; unauthorized authors are dropped before LLM invocation. | `agent/src/models.py`, `agent/src/state_db.py`, `agent/src/chatops.py`, `agent/src/main.py` |
| **LLM06: Excessive Agency** | LLM emits structured JSON validated by `LLMExtraction` (Pydantic). Deterministic Python code enforces `allowed_region`, `APP_SLUG_RE` (`^[a-z][a-z0-9-]{1,22}[a-z0-9]$`), `_TEAM_SLUG_RE` (`^[a-z0-9][a-z0-9_-]{1,39}$`), environment allowlist (`dev`, `staging`, `prod`), integer TTL (`1..72`), and `MAX_ACTIVE_APPS=3`. `AUTO_EVICT_OLDEST=true` is ignored unless `ALLOW_UNSAFE_AUTO_EVICT=true`. `validate_destroy_target()` validates both ChatOps and LLM destroy paths. `KindLocalRunner` and `reap_expired_namespaces.py` run `subprocess.run(..., shell=False)`. | `agent/src/guardrails.py`, `agent/src/config.py`, `agent/src/pipeline_runner.py`, `scripts/reap_expired_namespaces.py` |

Additional supply-chain protection in `GitHubActionsRunner._download_deploy_output()`: ZIP artifact extraction enforces `_MAX_ZIP_ENTRIES = 10`, `_MAX_ARTIFACT_BYTES = 1_048_576` (1 MiB), and rejects absolute paths or `..` traversal members.

---

## Shift-Left CI & Local Security Gates

All gates are executed via `bash scripts/security_gate.sh` and [`.github/workflows/ci-gate.yml`](../.github/workflows/ci-gate.yml). **Zero bypasses are allowed** (no `# nosec`, `.trivyignore`, `.gitleaksignore`, `# shellcheck disable`, `# trivy:ignore`, `continue-on-error: true`, or `--exit-code 0`).

| Gate | Tool & Pinned Version | Verification / Args |
| --- | --- | --- |
| Secret Scanning | `gitleaks` `8.30.1` | `gitleaks dir . --no-banner --redact --config .gitleaks.toml` |
| Forbidden Files & Patterns | `python3` + `scripts/audit_debrand.sh` | Blocks `.env`, `.env.*` (except `.env.example`), `*.tfstate*`, `*.pem`, `*.key`, `backend.hcl`, `*.tfvars` (except `*.tfvars.example`), private/cloud/GitHub/Slack key regexes, migration leftovers, unredacted emails/non-zero UUIDs, and broken or repo-escaping Markdown links |
| Silent Override Guard | `find` | Rejects any `*.auto.tfvars` file |
| Python SCA | `pip-audit` `2.10.1` | Audits `app/backend/requirements.txt`, `agent/requirements.txt`, `dashboard/requirements.txt` (skipped only with non-CI `--offline`, blocked when `CI=true`) |
| Python SAST | `bandit` `1.9.4` | `bandit -r app/backend/app agent/src dashboard scripts/reap_expired_namespaces.py -ll -q` |
| Python Lint | `ruff` `0.17.8` | `ruff check --no-cache app/backend charts/tests agent dashboard scripts` |
| Dockerfile Lint | `hadolint/hadolint:v2.14.0-alpine` | `docker run --rm --entrypoint hadolint -i hadolint/hadolint:v2.14.0-alpine - < <Dockerfile>` |
| Shell Lint | `shellcheck` `v0.12.0` | `shellcheck scripts/*.sh` |
| Unit Tests | `pytest` `9.2.0` | `pytest app/backend/tests charts/tests agent/tests dashboard/tests scripts/tests` |
| Helm & OPA/Conftest | `helm` `v4.3.3`, `conftest` `0.71.1`, `terraform` `1.17.3` | `helm lint`, `conftest verify --policy policies`, `helm template ... \| conftest test - --policy policies/kubernetes.rego`, `terraform fmt -check -recursive`, `terraform validate`, HCL tests with `policies/terraform.rego` and `policies/terraform_aks.rego` (plus `tfplan.json` check in `infra-lifecycle.yml`) |
| IaC Misconfig Scan | `trivy` `0.77.0` | `trivy config --severity HIGH,CRITICAL --exit-code 1` on `charts/inventory-app`, `infra/bootstrap`, `infra/aks` |
| Container CVE & UID Check | `trivy` `0.77.0` | Asserts `kubeops-backend` runs as UID `10001` and `kubeops-frontend` as UID `101`; `trivy image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1` |

`deploy.yml` and `ttl-reaper.yml` additionally pin `kubectl` `v1.38.0` via SHA-256 checksum verification.

---

## Container & Kubernetes Hardening

| Component | Base Image | UID / GID | Hardening Controls |
| --- | --- | --- | --- |
| **Backend (`app/backend/`)** | `python:3.12-slim` (multi-stage wheel build) | `10001:10001` (`appuser`, `/usr/sbin/nologin`) | `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, `automountServiceAccountToken: false`, `emptyDir` `/tmp`, `ClusterIP` only |
| **Frontend (`app/frontend/`)** | `nginx/nginx-unprivileged:1.30-alpine` (`apk upgrade --no-cache`) | `101:101` | Same pod/container security context; writable `emptyDir` only on `/tmp` and `/var/cache/nginx`; serves port `8080` |
| **PostgreSQL** | `postgres:16-alpine` | `70:70` (`fsGroup: 70`) | Same pod/container security context; writable `emptyDir` on `/var/lib/postgresql/data`, `/var/run/postgresql`, `/tmp`; `ClusterIP` only |

**Kubernetes Policy & Network Isolation (`charts/inventory-app/` + `policies/kubernetes.rego`):**
- **5 Calico `NetworkPolicy` resources** per `app-<slug>` namespace:
  - `default-deny-all`: blocks all Ingress and Egress by default.
  - `allow-dns-egress`: allows UDP/TCP `53` to `kube-system`.
  - `frontend-netpol`: Ingress TCP `8080`; Egress only to `backend` TCP `8000`.
  - `backend-netpol`: Ingress only from `frontend` TCP `8000`; Egress only to `postgres` TCP `5432`.
  - `postgres-netpol`: Ingress only from `backend` TCP `5432`; no egress.
- **`ResourceQuota` (`<app>-quota`):** `pods: 10`, `requests.cpu: 2`, `requests.memory: 2Gi`, `limits.cpu: 4`, `limits.memory: 4Gi`.
- **OPA `kubernetes.rego` enforces:** `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `drop: ["ALL"]`, empty `capabilities.add`, `readOnlyRootFilesystem: true`, no `:latest` tags (even with `@sha256:`), explicit tag or digest required, explicit CPU/memory requests and limits, internal `backend`/`postgres` services must be `ClusterIP`, and `kubeops.io/expires-at` must be an annotation (never a label).
- **Secrets handling in CI/local deploy:** Random 24-character DB passwords are generated per deploy, masked via `::add-mask::` in CI, written to a `0600` temp file, passed via `-f`, and deleted immediately in an `on_exit` trap.

> **Known trade-off:** `charts/inventory-app/templates/backend.yaml` sets `ALLOWED_ORIGINS: "*"` for ephemeral dynamic endpoints, while `docker-compose.yml` restricts origins to `http://127.0.0.1:8080,http://localhost:8080`. Also, `charts/inventory-app/templates/_helpers.tpl` accepts `appName` lengths `2..42`, whereas `guardrails.py`, `deploy.yml`, `kind_demo.sh`, and `reap_expired_namespaces.py` enforce the stricter `3..24`-character slug (`^[a-z][a-z0-9-]{1,22}[a-z0-9]$`).

---

## Cloud Identity & Remote State Hardening

### Two Least-Privilege Entra ID OIDC Identities (`infra/bootstrap/main.tf`)

Federated credentials trust `https://token.actions.githubusercontent.com` (`audience: api://AzureADTokenExchange`) scoped to `repo:Yussf101/kubeops-agent:ref:refs/heads/main` and `repo:Yussf101/kubeops-agent:environment:production`.

| Identity | Used By | Scope & RBAC Roles | Explicitly Excluded |
| --- | --- | --- | --- |
| **`kubeops-agent-infra-oidc`** | `infra-lifecycle.yml` | Storage Account (`tfstate`): `Storage Blob Data Contributor`, `Storage Account Contributor` (to toggle temporary runner `/32` IP rule). `rg-kubeops-aks`: `Contributor`, `Role Based Access Control Administrator`. | No subscription-wide `Contributor`; cannot access Key Vault secrets or `rg-kubeops-bootstrap` outside `tfstate` |
| **`kubeops-agent-cd-oidc`** | `deploy.yml`, `ttl-reaper.yml` | `rg-kubeops-aks`: `AcrPush`, `Azure Kubernetes Service Contributor Role` (to toggle temporary runner `/32` IP on AKS API allowlist), `Reader`. Key Vault: `Key Vault Secrets User`. | Zero `tfstate` access; zero `Contributor` or RBAC write roles |

- **Fallback flag (`enable_entra_oidc`):** If an Azure tenant blocks Entra ID App Registrations (`allowedToCreateApps = false` as reported by `scripts/azure_preflight.sh`), set `enable_entra_oidc = false` in `infra/bootstrap/terraform.tfvars` to skip creating the OIDC apps while keeping bootstrap resources intact.

### Remote `tfstate` & Key Vault Hardening (`infra/bootstrap/main.tf`)

- **Storage Account (`stkubeops<suffix>`):** `shared_access_key_enabled = false`, `default_to_oauth_authentication = true`, `min_tls_version = "TLS1_2"`, `https_traffic_only_enabled = true`, `allow_nested_items_to_be_public = false`, `infrastructure_encryption_enabled = true`, blob `versioning_enabled = true`, 7-day blob & container soft delete, `network_rules { default_action = "Deny", bypass = ["AzureServices"] }`, private `tfstate` container. Accessed strictly with `use_azuread_auth = true`.
- **Key Vault (`kv-kubeops-<suffix>`):** `rbac_authorization_enabled = true`, `soft_delete_retention_days = 7`, `purge_protection_enabled = true`, `network_acls { default_action = "Deny", bypass = "AzureServices" }`. Enforced in `infra/bootstrap/` only via `policies/terraform_aks.rego` so disposable `infra/aks/` teardown never deletes or collides on Key Vaults.
- **Ephemeral Runner `/32` IP Allowlisting:** Workflows fetch their public IPv4 via `https://api.ipify.org`, validate it is a non-wildcard IPv4 `/32`, add it temporarily to `tfstate` firewall or AKS `api_server_access_profile.authorized_ip_ranges`, and remove/restore the original rules inside an `if: always()` step. Wildcard CIDRs (`0.0.0.0/0`, `::/0`) are rejected by Terraform variable validation and workflow scripts.

---

## Dashboard Read-Only Isolation & Audit Integrity Chain

### Dashboard (`dashboard/app.py`)
- **Network binding:** `validate_loopback_host()` restricts `DASHBOARD_HOST` to `127.0.0.1` or `localhost` (default `127.0.0.1:8088`). OpenAPI/Swagger endpoints are disabled (`docs_url=None`, `redoc_url=None`, `openapi_url=None`).
- **Strictly GET-only & read-only SQLite:** Exposes only `GET /`, `GET /api/overview`, `GET /api/audit`, and `GET /api/health-probe`. Opens `agent/data/agent_state.db` via read-only SQLite file URI (`?mode=ro`) and immediately executes `PRAGMA query_only = ON;`. Never loads `.env` files.
- **SSRF-safe health probing:** `/api/health-probe` reads target `api_url` values exclusively from active rows in read-only SQLite (never user query parameters), validates `http`/`https` scheme and non-empty netloc, sets `follow_redirects=False`, and enforces a `3.0s` timeout.
- **Security headers:** Applies `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, strict `Content-Security-Policy` (`default-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, `form-action 'none'`), and `Cache-Control: no-store` on `/api/*`.

### SHA-256 Audit Chain (`agent/src/audit.py`)
Every audit event appended to `agent/data/audit.jsonl` (POSIX mode `0600`) contains `ts`, `event`, `issue_number`, `prev_hash` (genesis `"0" * 64`), event-specific fields, and `entry_hash` computed as the SHA-256 digest of the canonical JSON (`sort_keys=True, separators=(",", ":")`) excluding `entry_hash`. Verification uses constant-time digest comparison (`hmac.compare_digest`) in the dashboard and fails closed on missing files, invalid JSON, or any hash mismatch:

```bash
python3 -m agent.src.audit --verify --log-path agent/data/audit.jsonl
```
