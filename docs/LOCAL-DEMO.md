# Local Demo Guide (`$0`, Zero Azure Credits)

This guide walks through the complete KubeOps Agent workflow locally — toolchain preflight, all 10 blocking security gates, hardened Docker Compose, local `kind` Kubernetes deployments with targeted rollback, the agent control plane, and the read-only Mission Control dashboard.

---

## 1. Prerequisites & Toolchain Preflight

Required tools: `python3`, `pytest`, `bandit`, `pip-audit`, `ruff`, `kind`, `helm`, `kubectl`, `terraform`, `az`, `trivy`, `conftest`, `gitleaks`, `hadolint`, `shellcheck`, and a running Docker daemon.

> On Windows, run bash scripts inside **WSL 2** or Git Bash, and make sure Docker Desktop is already running before starting. (An optional WSL helper is provided at `scripts/install_wsl_toolchain.sh`.)

Run the read-only preflight check:

```bash
bash scripts/preflight_local.sh
```

Expected output ends with:

```text
Preflight PASSED: all 16 checks succeeded.
```

---

## 2. Run the 10-Stage Blocking Security Gate

```bash
bash scripts/security_gate.sh
```

This runs: Gitleaks, sensitive-file & pattern hygiene (plus `scripts/audit_debrand.sh`), `*.auto.tfvars` guard, `pip-audit`, `bandit -ll`, `ruff --no-cache`, `hadolint` (`hadolint/hadolint:v2.14.0-alpine`), `shellcheck`, `pytest`, and Helm lint / OPA `conftest` / `trivy config` across `charts/inventory-app`, `infra/bootstrap`, and `infra/aks`.

Expected sentinel:

```text
SECURITY_GATE_PASSED
```

> **Offline note (non-CI only):** If you have no internet access for `pip-audit` advisory lookups, pass `--offline`:
> ```bash
> bash scripts/security_gate.sh --offline
> ```
> `--offline` is explicitly forbidden when `CI=true` and is never used in GitHub Actions.

---

## 3. Hardened Docker Compose Stack

Build and start PostgreSQL 16, the FastAPI backend (`UID 10001`), and the unprivileged Nginx frontend (`UID 101`) with `cap_drop: [ALL]`, `no-new-privileges:true`, `read_only: true`, and CPU/memory limits:

```bash
docker compose up -d --build
```

Verify the full CRUD lifecycle (`GET /health` with `database: "ok"`, `POST` `201`, `GET` `200`, `PUT` `200`, `DELETE` `204`, `GET` `404`):

```bash
bash scripts/smoke_crud.sh http://127.0.0.1:8080
```

> Always pass `http://127.0.0.1:8080` explicitly: `docker-compose.yml` binds the frontend to `127.0.0.1:8080`, whereas `smoke_crud.sh` defaults to `http://127.0.0.1:18080` when called with no argument.

Expected sentinel: `SMOKE_CRUD_OK`.

Open `http://127.0.0.1:8080` in your browser to inspect the Inventory UI, then tear down cleanly:

```bash
docker compose down -v
```

---

## 4. Local `kind` Cluster & Targeted Rollback Proof

`scripts/kind_demo.sh` manages a local cluster named `kubeops-local` (context `kind-kubeops-local`) using the exact same `charts/inventory-app` Helm chart deployed on AKS.

### 4.1 Create Cluster & Load Local Images

```bash
bash scripts/kind_demo.sh up
```

Builds `kubeops-backend:local` and `kubeops-frontend:local`, loads them into `kind`, and prints `UP_OK`.

### 4.2 Deploy a Healthy Application (Sibling)

Syntax: `scripts/kind_demo.sh deploy <app_slug> [ttl_hours] [environment] [fault_injection]`
- `app_slug`: `^[a-z][a-z0-9-]{1,22}[a-z0-9]$` (3–24 chars)
- `ttl_hours`: integer `1..72` (default `2`)
- `environment`: `dev`, `staging`, or `prod` (default `dev`)
- `fault_injection`: `false` or `true` (default `false`)

```bash
bash scripts/kind_demo.sh deploy demo-ok 2 dev false
```

The script applies `templates/namespace.yaml` with `kubeops.io/*` labels and `kubeops.io/expires-at` annotation, runs `helm upgrade --install --wait --timeout 180s`, opens a loopback `port-forward` on an ephemeral port, runs `smoke_crud.sh`, and prints:

```text
FRONT_URL=http://127.0.0.1:<PORT>
API_URL=http://127.0.0.1:<PORT>
DEPLOY_OK
```

### 4.3 Prove Targeted Rollback & Sibling Isolation

Deploy a second app with `fault_injection=true` (switches backend readiness probe to `/nonexistent-fault-probe`):

```bash
bash scripts/kind_demo.sh deploy demo-fail 2 dev true
```

Expected behavior:
1. Helm wait fails on the readiness probe timeout.
2. The `on_exit` trap uninstalls `demo-fail` and deletes **only** `app-demo-fail`.
3. Output prints `ROLLED_BACK` and exits non-zero.
4. Confirm sibling `app-demo-ok` is still running and untouched:

```bash
kubectl --context kind-kubeops-local get namespaces -l kubeops.io/managed-by=kubeops-agent
kubectl --context kind-kubeops-local get pods -n app-demo-ok
```

### 4.4 Test the TTL Reaper Dry-Run Against `kind`

```bash
python3 scripts/reap_expired_namespaces.py \
  --kube-context kind-kubeops-local \
  --dry-run \
  --now 2099-01-01T00:00:00Z
```

This prints a JSON summary showing `app-demo-ok` as a candidate without deleting it.

### 4.5 Clean Up `kind`

```bash
bash scripts/kind_demo.sh destroy demo-ok
bash scripts/kind_demo.sh down
```

Expected sentinels: `DESTROY_OK`, then `DOWN_OK`.

---

## 5. Agent Control Plane (`agent/src/main.py`)

Copy the example config (never commit `.env`):

```bash
cp agent/.env.example agent/.env
chmod 600 agent/.env
```

Key settings in `agent/.env`:

| Variable | Default in `.env.example` | Purpose |
| --- | --- | --- |
| `GITHUB_REPO` | `Yussf101/kubeops-agent` | Target repository for GitHub Issues & Actions |
| `GITHUB_TOKEN` | `<YOUR_GITHUB_TOKEN>` | GitHub token (required for polling; read/write issues & workflows in `github` mode) |
| `ALLOWED_ISSUE_AUTHORS` | `Yussf101` | Comma-separated allowlist for issue creators **and** commenters |
| `OPENAI_BASE_URL` | `https://generativelanguage.googleapis.com/v1beta/openai` | OpenAI-compatible API base (or `http://127.0.0.1:11434/v1` for local Ollama) |
| `OPENAI_MODEL` | `gemini-2.5-flash` | Model name for strict JSON extraction |
| `OPENAI_API_KEY` | `<YOUR_GEMINI_API_KEY>` | LLM API key (may be empty for loopback `127.0.0.1` / `localhost` Ollama) |
| `PIPELINE_MODE` | `mock` | `mock` (no cluster), `kind` (drives `scripts/kind_demo.sh`), or `github` (dispatches `deploy.yml`) |
| `KIND_SCRIPT_PATH` | `scripts/kind_demo.sh` | Script invoked when `PIPELINE_MODE=kind` |
| `ALLOWED_REGION` | `francecentral` | Single region permitted by deterministic guardrails |
| `DEFAULT_TTL_HOURS` | `2` | Default namespace TTL (`1..72` hours) |
| `MAX_ACTIVE_APPS` | `3` | Concurrent deployment quota |
| `ALLOW_UNSAFE_AUTO_EVICT` | `false` | Safety lock preventing auto-eviction of oldest apps |
| `AUTO_EVICT_OLDEST` | `false` | Ignored unless `ALLOW_UNSAFE_AUTO_EVICT=true` |
| `MAX_LLM_CALLS_PER_TICKET` | `5` | Per-issue LLM circuit breaker |
| `POLL_INTERVAL_SEC` | `25` | Polling loop interval in continuous mode |
| `STATE_DB_PATH` | `agent/data/agent_state.db` | Local SQLite state database (gitignored) |
| `AUDIT_LOG_PATH` | `agent/data/audit.jsonl` | Local SHA-256 hash-chained audit log (gitignored) |

> **Before running `--once` or `--self-test`:** Replace `<YOUR_GITHUB_TOKEN>` in `agent/.env` with a real GitHub token, and replace `<YOUR_GEMINI_API_KEY>` with a real API key — or point `OPENAI_BASE_URL=http://127.0.0.1:11434/v1` with a blank `OPENAI_API_KEY=` for local loopback Ollama. Leaving the `<YOUR_...>` placeholder strings in `agent/.env` sends literal invalid credentials and causes **HTTP 401** errors. The `--stats` command works immediately without any tokens because it only reads local SQLite.

### CLI Commands

```bash
# Works immediately without tokens (reads local SQLite state only)
python3 -m agent.src.main --env-file agent/.env --stats

# Optional: verify LLM extraction connectivity (replace <YOUR_GEMINI_API_KEY> or use loopback Ollama first)
python3 -m agent.src.llm_client --self-test --env-file agent/.env

# Run a single polling pass and exit (replace <YOUR_GITHUB_TOKEN> first to avoid HTTP 401)
python3 -m agent.src.main --env-file agent/.env --once

# Run continuously (Ctrl+C to stop)
python3 -m agent.src.main --env-file agent/.env

# Verify SHA-256 hash-chain integrity of audit.jsonl
python3 -m agent.src.audit --verify --log-path agent/data/audit.jsonl
```

Switch `PIPELINE_MODE=kind` in `agent/.env` while the `kubeops-local` cluster is up (`bash scripts/kind_demo.sh up`) to have real GitHub Issues provision live `kind` namespaces automatically.

---

## 6. Read-Only Mission Control Dashboard (`127.0.0.1:8088`)

Start the dashboard (strictly loopback-only, read-only SQLite, never reads `.env`):

```bash
python3 -m dashboard.app
```

Override defaults only with loopback hosts (`127.0.0.1` or `localhost`) and env vars `DASHBOARD_HOST`, `DASHBOARD_PORT` (default `8088`), `STATE_DB_PATH` (default `agent/data/agent_state.db`), `AUDIT_LOG_PATH` (default `agent/data/audit.jsonl`), and `MAX_ACTIVE_APPS` (default `3`).

Endpoints exposed (GET only):

| Endpoint | Description |
| --- | --- |
| `GET /` | Mission Control single-page UI (`dashboard/static/index.html`) |
| `GET /api/overview` | Quota utilization, FinOps estimates, SHA-256 cache hit rate, active/destroyed deployments, tickets, and `audit_integrity` |
| `GET /api/audit?limit=50` | Latest audit entries (`1..500`, reverse chronological) + live hash-chain verification |
| `GET /api/health-probe` | SSRF-safe live `/health` probes against active deployment `api_url`s recorded in SQLite |

Verify from CLI:

```bash
curl -sS http://127.0.0.1:8088/api/overview | python3 -m json.tool
curl -sS "http://127.0.0.1:8088/api/audit?limit=10" | python3 -m json.tool
curl -sS http://127.0.0.1:8088/api/health-probe | python3 -m json.tool
```
