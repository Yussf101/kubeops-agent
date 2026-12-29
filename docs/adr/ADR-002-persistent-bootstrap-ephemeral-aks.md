# ADR-002: Split Persistent Bootstrap and Ephemeral AKS Terraform Stacks

**Status:** Accepted
**Date:** 2026-12-29

## Context

Under an Azure for Students subscription (`$100` credit pool, `$5/month` budget cap), keeping an AKS cluster and container registry running continuously wastes credits, while destroying everything in a single Terraform state creates operational hazards: Key Vault soft-delete/purge-protection collisions, lost remote state backends, and recreation of Entra ID OIDC identities and GitHub repository variables on every demo cycle.

## Decision

Split Infrastructure-as-Code into two independent Terraform root modules with separate lifecycles:

1. **Persistent foundation — [infra/bootstrap/](../../infra/bootstrap/main.tf):** Applied rarely by an operator and never touched by CI teardown. It provisions:
   - `rg-kubeops-bootstrap` (persistent foundation) and an empty `rg-kubeops-aks` (`$0/mo` idle) so the ephemeral CI identity stays resource-group scoped.
   - Remote Terraform state Storage Account (`stkubeops<suffix>`) with `shared_access_key_enabled = false`, `default_to_oauth_authentication = true`, `min_tls_version = "TLS1_2"`, `infrastructure_encryption_enabled = true`, blob versioning, 7-day soft delete, and `default_action = "Deny"` network firewall.
   - Azure Key Vault (`kv-kubeops-<suffix>`) with `rbac_authorization_enabled = true`, `soft_delete_retention_days = 7`, `purge_protection_enabled = true`, and `default_action = "Deny"` network ACLs.
   - Separate Entra ID OIDC applications/service principals (gated by `enable_entra_oidc`) and the subscription FinOps budget (`budget-kubeops-agent-monthly`).
2. **Ephemeral workload stack — [infra/aks/](../../infra/aks/main.tf):** Uses remote state stored in the bootstrap Storage Account (`backend "azurerm" { use_azuread_auth = true }`, configured via `backend.hcl`) and reads `rg-kubeops-aks` as a read-only `data` source. It provisions only disposable compute/registry resources:
   - `azurerm_container_registry.acr` (`sku = "Basic"`, `admin_enabled = false`).
   - `azurerm_kubernetes_cluster.aks` (`sku_tier = "Free"`, `node_count = 1`, `Standard_B2s` default, `network_plugin = "azure"`, `network_policy = "calico"`, `oidc_issuer_enabled = true`, `workload_identity_enabled = true`, and required `api_server_authorized_ip_ranges` rejecting `0.0.0.0/0` and `::/0`).
   - `AcrPull` role assignment for the AKS kubelet managed identity.

Automated lifecycle management runs exclusively on `infra/aks/` via [infra-lifecycle.yml](../../.github/workflows/infra-lifecycle.yml) (`up`, `stop`, `start`, `down`), enforcing `policies/terraform.rego` and [policies/terraform_aks.rego](../../policies/terraform_aks.rego) on `tfplan.json` before `terraform apply`.

## Alternatives Considered

- **Single monolithic Terraform root module:** Destroying AKS would tear down remote state, Key Vault (blocked by purge protection), OIDC app registrations, and the FinOps budget alert.
- **Terraform workspaces within one state directory:** Shares provider privileges and blast radius between persistent governance resources and disposable compute.

## Consequences & Trade-offs

- **Benefits:** Clean `$0/mo` idle teardown via `infra-lifecycle.yml` (`action=down`), zero Key Vault purge-protection collisions, intact remote state history, and strict least-privilege separation enforced by [policies/terraform_aks.rego](../../policies/terraform_aks.rego) (which forbids `azurerm_key_vault` inside `infra/aks/`).
- **Trade-offs:** Operators must bootstrap once before using `infra/aks/`, pass backend config via `backend.hcl`, and temporarily allow/revoke the runner IP on the `Deny`-by-default `tfstate` storage firewall during CI runs.

## Verification

- `conftest test --combine --parser hcl2 --policy policies/terraform.rego` validates both stacks in [scripts/security_gate.sh](../../scripts/security_gate.sh).
- `conftest test --combine --parser hcl2 --policy policies/terraform_aks.rego --namespace terraform_aks infra/aks` enforces the Key Vault boundary.
- [infra-lifecycle.yml](../../.github/workflows/infra-lifecycle.yml) runs Conftest against `infra/aks/tfplan.json` prior to `terraform apply` and removes the temporary runner IP in an `always()` cleanup step.
