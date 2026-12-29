output "resource_group_name" {
  description = "Name of the resource group hosting the ephemeral AKS stack."
  value       = data.azurerm_resource_group.aks.name
}

output "aks_cluster_name" {
  description = "Name of the AKS Free Tier cluster."
  value       = azurerm_kubernetes_cluster.aks.name
}

output "aks_fqdn" {
  description = "FQDN of the AKS Kubernetes API server."
  value       = azurerm_kubernetes_cluster.aks.fqdn
}

output "acr_name" {
  description = "Name of the Azure Container Registry."
  value       = azurerm_container_registry.acr.name
}

output "acr_login_server" {
  description = "Login server URL of the Azure Container Registry."
  value       = azurerm_container_registry.acr.login_server
}

output "kubelet_identity_object_id" {
  description = "Object ID of the AKS kubelet managed identity granted AcrPull."
  value       = azurerm_kubernetes_cluster.aks.kubelet_identity[0].object_id
}
