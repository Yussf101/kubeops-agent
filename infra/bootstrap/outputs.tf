output "bootstrap_resource_group_name" {
  description = "Name of the persistent bootstrap resource group."
  value       = azurerm_resource_group.bootstrap.name
}

output "aks_resource_group_name" {
  description = "Name of the pre-created resource group targeted by ephemeral infra/aks deployments."
  value       = azurerm_resource_group.aks.name
}

output "tfstate_storage_account_name" {
  description = "Storage account hosting remote Terraform state with Entra RBAC authorization."
  value       = azurerm_storage_account.tfstate.name
}

output "tfstate_container_name" {
  description = "Private blob container hosting remote Terraform state."
  value       = azurerm_storage_container.tfstate.name
}

output "key_vault_name" {
  description = "Persistent Azure Key Vault name."
  value       = azurerm_key_vault.main.name
}

output "azure_tenant_id" {
  description = "Azure Entra ID tenant ID."
  value       = data.azurerm_client_config.current.tenant_id
}

output "azure_subscription_id" {
  description = "Azure subscription ID."
  value       = data.azurerm_subscription.current.subscription_id
}

output "azure_infra_client_id" {
  description = "Client ID of the infra-lifecycle GitHub Actions OIDC identity (null when enable_entra_oidc = false)."
  value       = var.enable_entra_oidc ? azuread_application.infra_lifecycle[0].client_id : null
}

output "azure_cd_client_id" {
  description = "Client ID of the cd-deploy/ttl-reaper GitHub Actions OIDC identity (null when enable_entra_oidc = false)."
  value       = var.enable_entra_oidc ? azuread_application.cd_deploy[0].client_id : null
}
