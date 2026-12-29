terraform {
  required_version = ">= 1.8.0"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }

  # Configure account/container/key via -backend-config=backend.hcl (Entra ID RBAC only).
  backend "azurerm" {
    use_azuread_auth = true
  }
}

provider "azurerm" {
  features {}
  storage_use_azuread = true
  # infra_lifecycle OIDC identity is RG-scoped with no subscription-level provider registration rights.
  resource_provider_registrations = "none"
}
