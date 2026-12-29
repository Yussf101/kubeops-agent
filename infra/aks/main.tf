locals {
  common_tags = {
    project     = var.project_name
    managed_by  = "terraform"
    environment = var.environment
    layer       = "aks"
  }
}

# Read-only lookup keeps the ephemeral lifecycle identity scoped to this RG without subscription-level permissions.
data "azurerm_resource_group" "aks" {
  name = var.resource_group_name
}

resource "random_string" "acr_suffix" {
  length  = 6
  lower   = true
  upper   = false
  special = false
  numeric = true
}

resource "azurerm_container_registry" "acr" {
  name                = "acrkubeops${random_string.acr_suffix.result}"
  resource_group_name = data.azurerm_resource_group.aks.name
  location            = var.location
  sku                 = "Basic"
  admin_enabled       = false
  tags                = local.common_tags
}

resource "azurerm_kubernetes_cluster" "aks" {
  name                              = var.cluster_name
  location                          = var.location
  resource_group_name               = data.azurerm_resource_group.aks.name
  dns_prefix                        = "kubeops-${random_string.acr_suffix.result}"
  sku_tier                          = "Free"
  kubernetes_version                = var.kubernetes_version
  role_based_access_control_enabled = true
  oidc_issuer_enabled               = true
  workload_identity_enabled         = true

  default_node_pool {
    name                         = "system"
    node_count                   = var.node_count
    vm_size                      = var.node_vm_size
    os_disk_size_gb              = 30
    os_disk_type                 = "Managed"
    temporary_name_for_rotation  = "sysrot"
    only_critical_addons_enabled = false
  }

  identity {
    type = "SystemAssigned"
  }

  network_profile {
    network_plugin    = "azure"
    network_policy    = "calico"
    load_balancer_sku = "standard"
  }

  api_server_access_profile {
    authorized_ip_ranges = var.api_server_authorized_ip_ranges
  }

  tags = local.common_tags
}

resource "azurerm_role_assignment" "aks_acr_pull" {
  scope                = azurerm_container_registry.acr.id
  role_definition_name = "AcrPull"
  principal_id         = azurerm_kubernetes_cluster.aks.kubelet_identity[0].object_id
}
