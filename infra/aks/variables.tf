variable "resource_group_name" {
  description = "Existing resource group created by infra/bootstrap for the ephemeral AKS stack."
  type        = string
  default     = "rg-kubeops-aks"

  validation {
    condition     = length(trimspace(var.resource_group_name)) > 0
    error_message = "resource_group_name must not be empty."
  }
}

variable "location" {
  description = "Azure region for AKS and ACR. Confirm it is allowed by scripts/azure_preflight.sh."
  type        = string
  default     = "francecentral"

  validation {
    condition     = length(trimspace(var.location)) > 0
    error_message = "location must not be empty."
  }
}

variable "environment" {
  description = "Deployment environment label applied via FinOps tags."
  type        = string
  default     = "portfolio"

  validation {
    condition     = length(trimspace(var.environment)) > 0
    error_message = "environment must not be empty."
  }
}

variable "project_name" {
  description = "Project identifier applied via FinOps tags."
  type        = string
  default     = "kubeops-agent"

  validation {
    condition     = length(trimspace(var.project_name)) > 0
    error_message = "project_name must not be empty."
  }
}

variable "cluster_name" {
  description = "Name of the ephemeral AKS Free Tier cluster."
  type        = string
  default     = "aks-kubeops-portfolio"

  validation {
    condition     = length(trimspace(var.cluster_name)) > 0
    error_message = "cluster_name must not be empty."
  }
}

variable "node_count" {
  description = "Number of nodes in the AKS default system pool. Locked to 1 for Azure for Students FinOps."
  type        = number
  default     = 1

  validation {
    condition     = var.node_count == 1
    error_message = "node_count must be exactly 1 to stay within Azure for Students budget limits."
  }
}

variable "node_vm_size" {
  description = "2-vCPU VM SKU confirmed available by scripts/azure_preflight.sh."
  type        = string
  default     = "Standard_B2s"

  validation {
    condition     = length(trimspace(var.node_vm_size)) > 0
    error_message = "node_vm_size must not be empty."
  }
}

variable "kubernetes_version" {
  description = "Optional explicit AKS Kubernetes version. Leave null to use Azure's supported default GA patch."
  type        = string
  default     = null
  nullable    = true
}

variable "api_server_authorized_ip_ranges" {
  description = "Required CIDR allowlist for the AKS API server endpoint (e.g. operator/CI runner /32 egress IPs). Broad open ranges (0.0.0.0/0, ::/0) are rejected."
  type        = list(string)

  validation {
    condition     = length(var.api_server_authorized_ip_ranges) > 0
    error_message = "api_server_authorized_ip_ranges must contain at least one CIDR block."
  }

  validation {
    condition     = alltrue([for cidr in var.api_server_authorized_ip_ranges : can(cidrhost(cidr, 0))])
    error_message = "Every entry in api_server_authorized_ip_ranges must be a valid CIDR block."
  }

  validation {
    condition     = alltrue([for cidr in var.api_server_authorized_ip_ranges : !contains(["0.0.0.0/0", "::/0"], cidr)])
    error_message = "api_server_authorized_ip_ranges must not allow unrestricted access (0.0.0.0/0 or ::/0)."
  }
}
