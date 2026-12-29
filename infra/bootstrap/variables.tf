variable "location" {
  description = "Azure region slug for persistent bootstrap resources and the ephemeral AKS target resource group."
  type        = string
  default     = "francecentral"

  validation {
    condition     = can(regex("^[a-z0-9]+$", var.location))
    error_message = "location must be a valid lowercase Azure region slug (for example, francecentral)."
  }
}

variable "environment" {
  description = "Environment tag applied to all bootstrap resources."
  type        = string
  default     = "portfolio"

  validation {
    condition     = length(trimspace(var.environment)) > 0
    error_message = "environment must be a non-empty string."
  }
}

variable "project_name" {
  description = "Project slug used in resource naming and FinOps tags."
  type        = string
  default     = "kubeops-agent"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.project_name))
    error_message = "project_name must start with a lowercase letter and contain only lowercase letters, digits, and hyphens."
  }
}

variable "github_repo" {
  description = "GitHub repository (owner/name) trusted by Entra ID OIDC federated credentials."
  type        = string
  default     = "Yussf101/kubeops-agent"

  validation {
    condition     = can(regex("^[^/]+/[^/]+$", var.github_repo))
    error_message = "github_repo must match the format 'owner/repo'."
  }
}

variable "monthly_budget_amount" {
  description = "Monthly FinOps budget cap in USD (Azure for Students safety guardrail)."
  type        = number
  default     = 5

  validation {
    condition     = var.monthly_budget_amount >= 1 && var.monthly_budget_amount <= 5
    error_message = "monthly_budget_amount must be between 1 and 5 USD/month."
  }
}

variable "alert_emails" {
  description = "Notification email addresses for FinOps budget threshold alerts. Supply at least one valid address in terraform.tfvars."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for email in var.alert_emails :
      email != "<YOUR_ALERT_EMAIL>" && can(regex("^[^\\s@<>]+@[^\\s@<>]+\\.[^\\s@<>]+$", email))
    ])
    error_message = "Every entry in alert_emails must be a valid email address and cannot be the <YOUR_ALERT_EMAIL> placeholder."
  }
}

variable "enable_entra_oidc" {
  description = "Create separate Entra ID OIDC applications and federated credentials for GitHub Actions. Set false only if the tenant restricts App Registration."
  type        = bool
  default     = true
}

variable "tfstate_allowed_ips" {
  description = "Operator or CI public IPv4 addresses/CIDRs allowed through the tfstate Storage Account firewall."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for ip in var.tfstate_allowed_ips :
      !strcontains(ip, "<YOUR_PUBLIC_IP>") && !contains(["0.0.0.0/0", "0.0.0.0", "::/0"], ip) && can(regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}(/([0-9]|[1-2][0-9]|3[0-2]))?$", ip))
    ])
    error_message = "Every entry in tfstate_allowed_ips must be a valid IPv4 address or CIDR, cannot be wildcard (0.0.0.0/0, 0.0.0.0, ::/0), and cannot contain the <YOUR_PUBLIC_IP> placeholder."
  }
}

variable "key_vault_allowed_ips" {
  description = "Operator or CI public IPv4 addresses/CIDRs allowed through the Key Vault firewall."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for ip in var.key_vault_allowed_ips :
      !strcontains(ip, "<YOUR_PUBLIC_IP>") && !contains(["0.0.0.0/0", "0.0.0.0", "::/0"], ip) && can(regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}(/([0-9]|[1-2][0-9]|3[0-2]))?$", ip))
    ])
    error_message = "Every entry in key_vault_allowed_ips must be a valid IPv4 address or CIDR, cannot be wildcard (0.0.0.0/0, 0.0.0.0, ::/0), and cannot contain the <YOUR_PUBLIC_IP> placeholder."
  }
}

variable "budget_start_date" {
  description = "Start date for the monthly FinOps subscription budget (first day of a month, UTC ISO-8601)."
  type        = string
  default     = "2026-12-01T00:00:00Z"

  validation {
    condition     = can(regex("^[0-9]{4}-[0-9]{2}-01T00:00:00Z$", var.budget_start_date))
    error_message = "budget_start_date must match YYYY-MM-01T00:00:00Z."
  }
}
