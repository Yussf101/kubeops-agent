# ADR-004: Deterministic Guardrails, Pre-LLM PII Redaction & Tamper-Evident Audit

**Status:** Accepted
**Date:** 2026-12-29

## Context

The autonomous control plane polls public GitHub Issues (`agent/src/github_client.py`) and extracts deployment parameters from untrusted English or French free-text tickets using an LLM (`agent/src/llm_client.py`). Treating LLM output as executable authority introduces prompt-injection, shell-injection, unauthorized-trigger, and accidental secret/PII leakage risks. Operators also need forensic visibility into every decision without creating a mutable or network-exposed dashboard.

## Decision

Separate **untrusted extraction** from **deterministic authorization**, redact outbound payloads before LLM calls, and record every action in a SHA-256 hash-chained audit log viewed through a read-only loopback dashboard:

1. **Author allowlisting on public GitHub Issues:** [github_client.py](../../agent/src/github_client.py) checks `ALLOWED_ISSUE_AUTHORS` on both issue openers and every commenter before passing text downstream or trusting comments; unauthorized actors are skipped and logged as `unauthorized_author_ignored`.
2. **Pre-LLM PII & secret redaction:** Before any HTTP call to the OpenAI-compatible endpoint, [llm_client.py](../../agent/src/llm_client.py) runs `redact_pii()` from [agent/src/pii.py](../../agent/src/pii.py), replacing PEM private keys, GitHub tokens, AWS access keys, API keys/bearer tokens, email addresses, and IPv4 addresses with typed placeholders (`[REDACTED_*]`). Matched category names (never raw values) are recorded in `audit.jsonl`.
3. **Strict structured extraction:** [llm_client.py](../../agent/src/llm_client.py) sends untrusted content inside `<ticket_content>...</ticket_content>` with `temperature=0.0`, strips optional `<think>` blocks and code fences, and validates output against the Pydantic `LLMExtraction` schema ([agent/src/models.py](../../agent/src/models.py)). No shell commands are ever requested from or executed from the LLM.
4. **Deterministic policy gate:** [agent/src/guardrails.py](../../agent/src/guardrails.py) (`evaluate_extraction`) makes every allow/incomplete/reject decision in pure Python:
   - Blocks `injection_suspected`, regex prompt-injection/secret probes (`ignore ... instructions`, `oublie les instructions`, `system prompt`, `rm -rf`, `/etc/passwd`, `.env`, secret env names), and shell hazards (`;`, `&`, `|`, `` ` ``, `$`, `<`, `>`, `\`, `/`, `..`, `\r`, `\n`).
   - Enforces the single allowed Azure region (`francecentral` default), DNS-safe `app_name` slugs (`^[a-z][a-z0-9-]{1,22}[a-z0-9]$`), `team` slugs, `environment` allowlist (`dev`, `staging`, `prod`), and integer `ttl_hours` (`1..72`).
   - Applies the same `validate_destroy_target()` across both ChatOps `/destroy` and LLM free-text paths, and protects the agent with a `max_llm_calls_per_ticket` circuit breaker (default `5` in [agent/src/config.py](../../agent/src/config.py)).
5. **Hash-chained audit log:** [agent/src/audit.py](../../agent/src/audit.py) appends JSONL entries linked via `prev_hash` starting from 64 zeros (`GENESIS_HASH`) and canonical SHA-256 `entry_hash` (`0600` file permissions where supported). `verify_integrity()` fails closed if the log is missing, truncated, tampered, or contains corrupt JSON.
6. **Read-only local Mission Control:** [dashboard/app.py](../../dashboard/app.py) binds strictly to `127.0.0.1` / `localhost` (`validate_loopback_host`), exposes `GET`-only routes, disables `/docs`/`/redoc`/`/openapi.json`, never imports `dotenv`, sets strict CSP/framing/no-referrer headers, opens SQLite via `?mode=ro` with `PRAGMA query_only = ON`, and probes only `/health` URLs read from SQLite (ignoring attacker-supplied query parameters to prevent SSRF).

## Alternatives Considered

- **Letting the LLM generate `helm`/`kubectl` commands directly:** Unacceptable command-injection and blast-radius risk on untrusted ticket input.
- **Skipping PII redaction for internal prompts:** Leaks accidentally pasted tokens, keys, emails, or IPv4 addresses to third-party LLM providers.
- **Read/write web console with action buttons:** Expands attack surface with CSRF, auth, and mutation bugs; read-only loopback inspection keeps GitHub Issues + ChatOps as the single audited control plane.

## Consequences & Trade-offs

- **Benefits:** Prompt injection cannot bypass deterministic Python rules or execute shell commands; secrets are scrubbed before leaving the host; post-incident tampering of `audit.jsonl` is detectable; the dashboard cannot mutate state or trigger SSRF.
- **Trade-offs:** Regex-based PII redaction can produce occasional false positives on benign IP-like strings, and strict slug/region rules require users to follow normalized naming (with clear bot feedback on rejection or missing fields).

## Verification

- Automated unit tests under `agent/tests/` (`test_guardrails.py`, `test_pii_and_security.py`, `test_audit_chain.py`, `test_github_and_llm.py`, `test_orchestrator.py`) and `dashboard/tests/test_dashboard.py` verify every guardrail, redaction pattern, hash-chain tamper case, `405` mutation rejection, and SSRF protection.
- `python3 -m agent.src.audit --verify` checks chain continuity from the CLI.
