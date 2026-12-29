# ADR-003: Keyless GitHub-to-Azure OIDC with Split Identities

**Status:** Accepted
**Date:** 2026-12-29

## Context

Static Azure service principal client secrets (`ARM_CLIENT_SECRET`) stored in CI/CD repositories represent long-lived high-impact credentials that require manual rotation and risk accidental exposure. Additionally, granting a single CI identity full infrastructure and deployment privileges violates least privilege: application deployments and scheduled namespace cleanup never need Terraform state write access or broad `Contributor` rights over resource groups.

## Decision

Authenticate all GitHub Actions workflows to Azure exclusively via OpenID Connect (OIDC) federated credentials (`permissions: { id-token: write, contents: read }`, `azure/login@v2`, `ARM_USE_OIDC=true`, `ARM_USE_AZUREAD=true`) backed by two separate Entra ID applications created in [infra/bootstrap/main.tf](../../infra/bootstrap/main.tf):

1. **`kubeops-agent-infra-oidc`** — used solely by [infra-lifecycle.yml](../../.github/workflows/infra-lifecycle.yml):
   - Trusted subjects: `repo:<owner/repo>:ref:refs/heads/main` and `repo:<owner/repo>:environment:production` (`audience: api://AzureADTokenExchange`).
   - Roles: `Storage Blob Data Contributor` and `Storage Account Contributor` scoped to `azurerm_storage_account.tfstate` (the latter strictly to add/remove the ephemeral GitHub runner IP on the `Deny`-by-default firewall), plus `Contributor` and `Role Based Access Control Administrator` scoped exclusively to `rg-kubeops-aks` (never subscription-wide).
   - Paired with `resource_provider_registrations = "none"` in [infra/aks/providers.tf](../../infra/aks/providers.tf) so Terraform does not request subscription-level provider registration rights.
2. **`kubeops-agent-cd-oidc`** — used solely by [deploy.yml](../../.github/workflows/deploy.yml) and [ttl-reaper.yml](../../.github/workflows/ttl-reaper.yml):
   - Same GitHub OIDC issuer/audience/subject scoping.
   - Roles: `AcrPush`, `Azure Kubernetes Service Contributor Role` (required to temporarily allow/revoke the runner IP on `api_server_access_profile.authorized_ip_ranges`), and `Reader` scoped to `rg-kubeops-aks`, plus `Key Vault Secrets User` scoped to `azurerm_key_vault.main`. Holds zero `tfstate` access, zero generic `Contributor`, and zero RBAC assignment rights.

Because some Azure for Students / academic Entra ID tenants restrict `allowedToCreateApps`, [scripts/azure_preflight.sh](../../scripts/azure_preflight.sh) performs a read-only Day 0 check against Microsoft Graph (`policies/authorizationPolicy`), allowed regions, unrestricted 2-vCPU VM SKUs, and subscription RBAC roles, emitting `PREFLIGHT_VERDICT=PASS` or `PREFLIGHT_VERDICT=USE_FALLBACK`. The `enable_entra_oidc` boolean variable in [infra/bootstrap/variables.tf](../../infra/bootstrap/variables.tf) lets operators disable App Registration creation cleanly when restricted.

## Alternatives Considered

- **Static service principal secret (`ARM_CLIENT_SECRET`):** Long-lived secret requiring storage in GitHub Secrets and periodic rotation; rejected in favor of short-lived federated JWTs.
- **Single shared OIDC identity for all workflows:** Simpler setup, but grants the scheduled `ttl-reaper.yml` and `deploy.yml` workflows `tfstate` write and RG `Contributor` permissions they do not need.

## Consequences & Trade-offs

- **Benefits:** Zero static Azure credentials in GitHub Secrets, cryptographic short-lived tokens tied to `main` or `production`, and strict blast-radius separation between IaC lifecycle and app deployment/reaping.
- **Trade-offs:** Requires two GitHub repository variables (`AZURE_INFRA_CLIENT_ID`, `AZURE_CD_CLIENT_ID`), temporary IP firewall manipulation for runner access to both `tfstate` and the AKS API server (restored via `always()` steps), and a documented tenant restriction fallback (`enable_entra_oidc = false`).

## Verification

- [scripts/azure_preflight.sh](../../scripts/azure_preflight.sh) checks `defaultUserRolePermissions.allowedToCreateApps` and emits masked IDs without mutating Azure.
- [infra-lifecycle.yml](../../.github/workflows/infra-lifecycle.yml), [deploy.yml](../../.github/workflows/deploy.yml), and [ttl-reaper.yml](../../.github/workflows/ttl-reaper.yml) declare `id-token: write` and reference zero `ARM_CLIENT_SECRET` variables.
- [infra/bootstrap/main.tf](../../infra/bootstrap/main.tf) sets `shared_access_key_enabled = false` on the remote state Storage Account and `admin_enabled = false` on ACR in [infra/aks/main.tf](../../infra/aks/main.tf).
