locals {
  common_tags = {
    project     = var.project_name
    managed_by  = "terraform"
    environment = var.environment
    layer       = "bootstrap"
  }

  # Azure Storage ip_rules rejects /32 CIDR suffixes; bare IPv4 represents a single host.
  tfstate_sanitized_ips = [
    for ip in var.tfstate_allowed_ips : trimsuffix(ip, "/32")
  ]
}

data "azurerm_client_config" "current" {}

data "azurerm_subscription" "current" {}

resource "random_string" "suffix" {
  length  = 6
  lower   = true
  upper   = false
  special = false
  numeric = true
}

resource "azurerm_resource_group" "bootstrap" {
  name     = "rg-kubeops-bootstrap"
  location = var.location
  tags     = local.common_tags
}

# Pre-created empty resource group ($0/mo idle) so infra-lifecycle OIDC stays RG-scoped
# rather than holding subscription-wide Contributor permissions.
resource "azurerm_resource_group" "aks" {
  name     = "rg-kubeops-aks"
  location = var.location
  tags     = local.common_tags
}

resource "azurerm_storage_account" "tfstate" {
  name                              = "stkubeops${random_string.suffix.result}"
  resource_group_name               = azurerm_resource_group.bootstrap.name
  location                          = azurerm_resource_group.bootstrap.location
  account_tier                      = "Standard"
  account_replication_type          = "LRS"
  account_kind                      = "StorageV2"
  shared_access_key_enabled         = false
  default_to_oauth_authentication   = true
  min_tls_version                   = "TLS1_2"
  https_traffic_only_enabled        = true
  allow_nested_items_to_be_public   = false
  public_network_access_enabled     = true
  infrastructure_encryption_enabled = true

  blob_properties {
    versioning_enabled = true

    delete_retention_policy {
      days = 7
    }

    container_delete_retention_policy {
      days = 7
    }
  }

  network_rules {
    default_action = "Deny"
    bypass         = ["AzureServices"]
    ip_rules       = local.tfstate_sanitized_ips
  }

  tags = local.common_tags
}

resource "azurerm_storage_container" "tfstate" {
  name                  = "tfstate"
  storage_account_id    = azurerm_storage_account.tfstate.id
  container_access_type = "private"

  # Avoid RBAC propagation race when shared_access_key_enabled = false and storage_use_azuread = true.
  depends_on = [azurerm_role_assignment.operator_tfstate]
}

resource "azurerm_key_vault" "main" {
  name                       = "kv-kubeops-${random_string.suffix.result}"
  resource_group_name        = azurerm_resource_group.bootstrap.name
  location                   = azurerm_resource_group.bootstrap.location
  sku_name                   = "standard"
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  rbac_authorization_enabled = true
  soft_delete_retention_days = 7
  purge_protection_enabled   = true

  network_acls {
    default_action = "Deny"
    bypass         = "AzureServices"
    ip_rules       = var.key_vault_allowed_ips
  }

  tags = local.common_tags
}

resource "azurerm_role_assignment" "operator_tfstate" {
  scope                = azurerm_storage_account.tfstate.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = data.azurerm_client_config.current.object_id
}

resource "azurerm_role_assignment" "operator_key_vault" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Secrets Officer"
  principal_id         = data.azurerm_client_config.current.object_id
}

# --- Separate OIDC Identity 1: Infrastructure Lifecycle (infra/aks Terraform only) ---

resource "azuread_application" "infra_lifecycle" {
  count        = var.enable_entra_oidc ? 1 : 0
  display_name = "kubeops-agent-infra-oidc"
  owners       = [data.azurerm_client_config.current.object_id]
}

resource "azuread_service_principal" "infra_lifecycle" {
  count     = var.enable_entra_oidc ? 1 : 0
  client_id = azuread_application.infra_lifecycle[0].client_id
  owners    = [data.azurerm_client_config.current.object_id]
}

resource "azuread_application_federated_identity_credential" "infra_main" {
  count          = var.enable_entra_oidc ? 1 : 0
  application_id = azuread_application.infra_lifecycle[0].id
  display_name   = "github-actions-main"
  description    = "GitHub Actions OIDC for infra-lifecycle on refs/heads/main."
  audiences      = ["api://AzureADTokenExchange"]
  issuer         = "https://token.actions.githubusercontent.com"
  subject        = "repo:${var.github_repo}:ref:refs/heads/main"
}

resource "azuread_application_federated_identity_credential" "infra_production" {
  count          = var.enable_entra_oidc ? 1 : 0
  application_id = azuread_application.infra_lifecycle[0].id
  display_name   = "github-actions-production"
  description    = "GitHub Actions OIDC for infra-lifecycle in production environment."
  audiences      = ["api://AzureADTokenExchange"]
  issuer         = "https://token.actions.githubusercontent.com"
  subject        = "repo:${var.github_repo}:environment:production"
}

resource "azurerm_role_assignment" "infra_tfstate" {
  count                = var.enable_entra_oidc ? 1 : 0
  scope                = azurerm_storage_account.tfstate.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = azuread_service_principal.infra_lifecycle[0].object_id
}

# Needed solely to add/remove the ephemeral GitHub runner IP on the Deny-by-default tfstate firewall.
resource "azurerm_role_assignment" "infra_tfstate_network" {
  count                = var.enable_entra_oidc ? 1 : 0
  scope                = azurerm_storage_account.tfstate.id
  role_definition_name = "Storage Account Contributor"
  principal_id         = azuread_service_principal.infra_lifecycle[0].object_id
}

resource "azurerm_role_assignment" "infra_aks_contributor" {
  count                = var.enable_entra_oidc ? 1 : 0
  scope                = azurerm_resource_group.aks.id
  role_definition_name = "Contributor"
  principal_id         = azuread_service_principal.infra_lifecycle[0].object_id
}

resource "azurerm_role_assignment" "infra_aks_rbac_admin" {
  count                = var.enable_entra_oidc ? 1 : 0
  scope                = azurerm_resource_group.aks.id
  role_definition_name = "Role Based Access Control Administrator"
  principal_id         = azuread_service_principal.infra_lifecycle[0].object_id
}

# --- Separate OIDC Identity 2: Continuous Deployment & TTL Reaper (no tfstate/Contributor) ---

resource "azuread_application" "cd_deploy" {
  count        = var.enable_entra_oidc ? 1 : 0
  display_name = "kubeops-agent-cd-oidc"
  owners       = [data.azurerm_client_config.current.object_id]
}

resource "azuread_service_principal" "cd_deploy" {
  count     = var.enable_entra_oidc ? 1 : 0
  client_id = azuread_application.cd_deploy[0].client_id
  owners    = [data.azurerm_client_config.current.object_id]
}

resource "azuread_application_federated_identity_credential" "cd_main" {
  count          = var.enable_entra_oidc ? 1 : 0
  application_id = azuread_application.cd_deploy[0].id
  display_name   = "github-actions-main"
  description    = "GitHub Actions OIDC for deploy and ttl-reaper on refs/heads/main."
  audiences      = ["api://AzureADTokenExchange"]
  issuer         = "https://token.actions.githubusercontent.com"
  subject        = "repo:${var.github_repo}:ref:refs/heads/main"
}

resource "azuread_application_federated_identity_credential" "cd_production" {
  count          = var.enable_entra_oidc ? 1 : 0
  application_id = azuread_application.cd_deploy[0].id
  display_name   = "github-actions-production"
  description    = "GitHub Actions OIDC for deploy and ttl-reaper in production environment."
  audiences      = ["api://AzureADTokenExchange"]
  issuer         = "https://token.actions.githubusercontent.com"
  subject        = "repo:${var.github_repo}:environment:production"
}

resource "azurerm_role_assignment" "cd_acr_push" {
  count                = var.enable_entra_oidc ? 1 : 0
  scope                = azurerm_resource_group.aks.id
  role_definition_name = "AcrPush"
  principal_id         = azuread_service_principal.cd_deploy[0].object_id
}

# Scoped to AKS Contributor so deploy/ttl-reaper can temporarily allow/revoke the runner IP
# on api_server_access_profile.authorized_ip_ranges while holding zero tfstate or RBAC write access.
resource "azurerm_role_assignment" "cd_aks_contributor" {
  count                = var.enable_entra_oidc ? 1 : 0
  scope                = azurerm_resource_group.aks.id
  role_definition_name = "Azure Kubernetes Service Contributor Role"
  principal_id         = azuread_service_principal.cd_deploy[0].object_id
}

resource "azurerm_role_assignment" "cd_aks_reader" {
  count                = var.enable_entra_oidc ? 1 : 0
  scope                = azurerm_resource_group.aks.id
  role_definition_name = "Reader"
  principal_id         = azuread_service_principal.cd_deploy[0].object_id
}

resource "azurerm_role_assignment" "cd_key_vault_secrets_user" {
  count                = var.enable_entra_oidc ? 1 : 0
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azuread_service_principal.cd_deploy[0].object_id
}

# --- FinOps Subscription Budget Guardrail ($5/mo default) ---

resource "azurerm_consumption_budget_subscription" "student_guardrail" {
  name            = "budget-${var.project_name}-monthly"
  subscription_id = data.azurerm_subscription.current.id
  amount          = var.monthly_budget_amount
  time_grain      = "Monthly"

  time_period {
    start_date = var.budget_start_date
  }

  notification {
    enabled        = true
    threshold      = 50
    operator       = "GreaterThanOrEqualTo"
    threshold_type = "Actual"
    contact_emails = var.alert_emails
  }

  notification {
    enabled        = true
    threshold      = 80
    operator       = "GreaterThanOrEqualTo"
    threshold_type = "Actual"
    contact_emails = var.alert_emails
  }

  notification {
    enabled        = true
    threshold      = 100
    operator       = "GreaterThanOrEqualTo"
    threshold_type = "Forecasted"
    contact_emails = var.alert_emails
  }

  lifecycle {
    precondition {
      condition     = length(var.alert_emails) >= 1
      error_message = "Set at least one email address in alert_emails in terraform.tfvars before applying the FinOps budget."
    }
  }
}
