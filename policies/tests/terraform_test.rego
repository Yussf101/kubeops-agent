package main

import rego.v1

required_tags := {
	"project": "kubeops-agent",
	"managed_by": "terraform",
	"environment": "dev",
}

compliant_tfplan := {"resource_changes": [
	{
		"address": "azurerm_resource_group.main",
		"type": "azurerm_resource_group",
		"name": "main",
		"change": {
			"actions": ["create"],
			"after": {"name": "rg-kubeops", "tags": required_tags},
		},
	},
	{
		"address": "azurerm_kubernetes_cluster.main",
		"type": "azurerm_kubernetes_cluster",
		"name": "main",
		"change": {
			"actions": ["create"],
			"after": {
				"sku_tier": "Free",
				"default_node_pool": [{"node_count": 1}],
				"network_profile": [{"network_policy": "calico"}],
				"tags": required_tags,
			},
		},
	},
	{
		"address": "azurerm_container_registry.main",
		"type": "azurerm_container_registry",
		"name": "main",
		"change": {
			"actions": ["create"],
			"after": {"admin_enabled": false, "tags": required_tags},
		},
	},
	{
		"address": "azurerm_key_vault.main",
		"type": "azurerm_key_vault",
		"name": "main",
		"change": {
			"actions": ["create"],
			"after": {
				"soft_delete_retention_days": 7,
				"rbac_authorization_enabled": true,
				"tags": required_tags,
			},
		},
	},
	{
		"address": "azurerm_storage_account.state",
		"type": "azurerm_storage_account",
		"name": "state",
		"change": {
			"actions": ["create"],
			"after": {
				"shared_access_key_enabled": false,
				"min_tls_version": "TLS1_2",
				"blob_properties": [{"versioning_enabled": true}],
				"network_rules": [{"default_action": "Deny"}],
				"tags": required_tags,
			},
		},
	},
	{
		"address": "azurerm_consumption_budget_subscription.main",
		"type": "azurerm_consumption_budget_subscription",
		"name": "main",
		"change": {
			"actions": ["create"],
			"after": {"amount": 5},
		},
	},
]}

compliant_hcl := {"resource": {
	"azurerm_resource_group": {"main": {"name": "rg-kubeops", "tags": required_tags}},
	"azurerm_kubernetes_cluster": {"main": {
		"sku_tier": "Free",
		"default_node_pool": {"node_count": 1},
		"network_profile": {"network_policy": "cilium"},
		"tags": required_tags,
	}},
	"azurerm_container_registry": {"main": {"admin_enabled": false, "tags": required_tags}},
	"azurerm_key_vault": {"main": {
		"soft_delete_retention_days": 7,
		"rbac_authorization_enabled": true,
		"tags": required_tags,
	}},
	"azurerm_storage_account": {"state": {
		"shared_access_key_enabled": false,
		"min_tls_version": "TLS1_2",
		"blob_properties": {"versioning_enabled": true},
		"network_rules": {"default_action": "Deny"},
		"tags": required_tags,
	}},
	"azurerm_consumption_budget_subscription": {"main": {"amount": 5}},
}}

has_msg_containing(msgs, substr) if {
	some msg in msgs
	contains(lower(msg), lower(substr))
}

test_compliant_tfplan_passes if {
	count(deny) == 0 with input as compliant_tfplan
}

test_compliant_hcl_passes if {
	count(deny) == 0 with input as compliant_hcl
}

test_tfplan_delete_only_ignored if {
	plan := {"resource_changes": [{
		"address": "azurerm_container_registry.old",
		"type": "azurerm_container_registry",
		"name": "old",
		"change": {"actions": ["delete"], "after": null},
	}]}
	count(deny) == 0 with input as plan
}

test_tfplan_deny_aks_paid_tier if {
	plan := json.patch(compliant_tfplan, [{"op": "replace", "path": "/resource_changes/1/change/after/sku_tier", "value": "Standard"}])
	msgs := deny with input as plan
	has_msg_containing(msgs, "sku_tier")
}

test_tfplan_deny_aks_node_count_gt_1 if {
	plan := json.patch(compliant_tfplan, [{"op": "replace", "path": "/resource_changes/1/change/after/default_node_pool/0/node_count", "value": 2}])
	msgs := deny with input as plan
	has_msg_containing(msgs, "node_count")
}

test_tfplan_deny_aks_missing_network_policy if {
	plan := json.patch(compliant_tfplan, [{"op": "replace", "path": "/resource_changes/1/change/after/network_profile", "value": [{}]}])
	msgs := deny with input as plan
	has_msg_containing(msgs, "network_policy")
}

test_tfplan_deny_aks_invalid_network_policy if {
	plan := json.patch(compliant_tfplan, [{"op": "replace", "path": "/resource_changes/1/change/after/network_profile/0/network_policy", "value": "azure"}])
	msgs := deny with input as plan
	has_msg_containing(msgs, "network_policy")
}

test_hcl_deny_aks_paid_tier_and_nodes if {
	hcl := {"resource": {"azurerm_kubernetes_cluster": {"bad": {
		"sku_tier": "Standard",
		"default_node_pool": {"node_count": 3},
		"network_profile": {"network_policy": "kubenet"},
		"tags": required_tags,
	}}}}
	msgs := deny with input as hcl
	has_msg_containing(msgs, "sku_tier")
	has_msg_containing(msgs, "node_count")
	has_msg_containing(msgs, "network_policy")
}

test_tfplan_deny_acr_admin_enabled if {
	plan := json.patch(compliant_tfplan, [{"op": "replace", "path": "/resource_changes/2/change/after/admin_enabled", "value": true}])
	msgs := deny with input as plan
	has_msg_containing(msgs, "admin_enabled")
}

test_hcl_deny_acr_admin_enabled if {
	hcl := json.patch(compliant_hcl, [{"op": "replace", "path": "/resource/azurerm_container_registry/main/admin_enabled", "value": true}])
	msgs := deny with input as hcl
	has_msg_containing(msgs, "admin_enabled")
}

test_tfplan_deny_kv_soft_delete_and_rbac if {
	plan := json.patch(compliant_tfplan, [
		{"op": "replace", "path": "/resource_changes/3/change/after/soft_delete_retention_days", "value": 5},
		{"op": "replace", "path": "/resource_changes/3/change/after/rbac_authorization_enabled", "value": false},
	])
	msgs := deny with input as plan
	has_msg_containing(msgs, "soft_delete_retention_days")
	has_msg_containing(msgs, "rbac_authorization_enabled")
}

test_hcl_deny_kv_soft_delete_missing_and_rbac_missing if {
	hcl := {"resource": {"azurerm_key_vault": {"bad": {"tags": required_tags}}}}
	msgs := deny with input as hcl
	has_msg_containing(msgs, "soft_delete_retention_days")
	has_msg_containing(msgs, "rbac_authorization_enabled")
}

test_tfplan_deny_storage_security_controls if {
	plan := json.patch(compliant_tfplan, [
		{"op": "replace", "path": "/resource_changes/4/change/after/shared_access_key_enabled", "value": true},
		{"op": "replace", "path": "/resource_changes/4/change/after/min_tls_version", "value": "TLS1_0"},
		{"op": "replace", "path": "/resource_changes/4/change/after/blob_properties/0/versioning_enabled", "value": false},
		{"op": "replace", "path": "/resource_changes/4/change/after/network_rules/0/default_action", "value": "Allow"},
	])
	msgs := deny with input as plan
	has_msg_containing(msgs, "shared_access_key_enabled")
	has_msg_containing(msgs, "min_tls_version")
	has_msg_containing(msgs, "versioning_enabled")
	has_msg_containing(msgs, "default_action")
}

test_hcl_deny_storage_missing_blocks if {
	hcl := {"resource": {"azurerm_storage_account": {"bad": {
		"shared_access_key_enabled": false,
		"min_tls_version": "TLS1_2",
		"tags": required_tags,
	}}}}
	msgs := deny with input as hcl
	has_msg_containing(msgs, "versioning_enabled")
	has_msg_containing(msgs, "default_action")
}

test_tfplan_deny_budget_over_5 if {
	plan := json.patch(compliant_tfplan, [{"op": "replace", "path": "/resource_changes/5/change/after/amount", "value": 10}])
	msgs := deny with input as plan
	has_msg_containing(msgs, "amount")
}

test_hcl_deny_budget_over_5 if {
	hcl := json.patch(compliant_hcl, [{"op": "replace", "path": "/resource/azurerm_consumption_budget_subscription/main/amount", "value": 100}])
	msgs := deny with input as hcl
	has_msg_containing(msgs, "amount")
}

test_tfplan_deny_missing_finops_tags if {
	plan := json.patch(compliant_tfplan, [{"op": "replace", "path": "/resource_changes/0/change/after/tags", "value": {"project": "kubeops-agent"}}])
	msgs := deny with input as plan
	has_msg_containing(msgs, "managed_by")
	has_msg_containing(msgs, "environment")
}

test_hcl_deny_missing_finops_tags_on_acr if {
	hcl := json.patch(compliant_hcl, [{"op": "remove", "path": "/resource/azurerm_container_registry/main/tags"}])
	msgs := deny with input as hcl
	has_msg_containing(msgs, "project")
	has_msg_containing(msgs, "managed_by")
	has_msg_containing(msgs, "environment")
}

test_terraform_aks_denies_key_vault_in_tfplan if {
	plan := {"resource_changes": [{
		"address": "azurerm_key_vault.ephemeral",
		"type": "azurerm_key_vault",
		"name": "ephemeral",
		"change": {"actions": ["create"], "after": {"tags": required_tags}},
	}]}
	msgs := data.terraform_aks.deny with input as plan
	count(msgs) > 0
	has_msg_containing(msgs, "azurerm_key_vault")
}

test_terraform_aks_denies_key_vault_in_hcl if {
	hcl := {"resource": {"azurerm_key_vault": {"ephemeral": {"tags": required_tags}}}}
	msgs := data.terraform_aks.deny with input as hcl
	count(msgs) > 0
	has_msg_containing(msgs, "azurerm_key_vault")
}

test_terraform_aks_allows_non_kv_resources if {
	count(data.terraform_aks.deny) == 0 with input as {"resource_changes": [{
		"address": "azurerm_kubernetes_cluster.main",
		"type": "azurerm_kubernetes_cluster",
		"name": "main",
		"change": {"actions": ["create"], "after": {"sku_tier": "Free"}},
	}]}
	count(data.terraform_aks.deny) == 0 with input as {"resource": {"azurerm_kubernetes_cluster": {"main": {"sku_tier": "Free"}}}}
}

test_combined_hcl_budget_var_pass_and_deny if {
	base_combined := [
		{
			"path": "variables.tf",
			"contents": {"variable": {"monthly_budget_amount": [{"default": 5}]}},
		},
		{
			"path": "main.tf",
			"contents": {"resource": {"azurerm_consumption_budget_subscription": {"main": [{"amount": "${var.monthly_budget_amount}"}]}}},
		},
	]
	count(deny) == 0 with input as base_combined

	bad_combined := json.patch(base_combined, [{"op": "replace", "path": "/0/contents/variable/monthly_budget_amount/0/default", "value": 10}])
	msgs := deny with input as bad_combined
	has_msg_containing(msgs, "amount")
}

test_combined_hcl_node_count_var_pass_and_deny if {
	base_combined := [
		{
			"path": "variables.tf",
			"contents": {"variable": {"node_count": [{"default": 1}]}},
		},
		{
			"path": "main.tf",
			"contents": {"resource": {"azurerm_kubernetes_cluster": {"main": [{
				"sku_tier": "Free",
				"default_node_pool": [{"node_count": "${var.node_count}"}],
				"network_profile": [{"network_policy": "cilium"}],
				"tags": required_tags,
			}]}}},
		},
	]
	count(deny) == 0 with input as base_combined

	bad_combined := json.patch(base_combined, [{"op": "replace", "path": "/0/contents/variable/node_count/0/default", "value": 2}])
	msgs := deny with input as bad_combined
	has_msg_containing(msgs, "node_count")
}

test_combined_hcl_common_tags_local_pass_and_deny if {
	base_combined := [
		{
			"path": "locals.tf",
			"contents": {"locals": [{"common_tags": required_tags}]},
		},
		{
			"path": "main.tf",
			"contents": {"resource": {"azurerm_resource_group": {"main": [{"name": "rg-kubeops", "tags": "${local.common_tags}"}]}}},
		},
	]
	count(deny) == 0 with input as base_combined

	bad_tags := {"project": "kubeops-agent", "managed_by": "terraform"}
	bad_combined := json.patch(base_combined, [{"op": "replace", "path": "/0/contents/locals/0/common_tags", "value": bad_tags}])
	msgs := deny with input as bad_combined
	has_msg_containing(msgs, "environment")
}

test_terraform_aks_denies_key_vault_in_combined_hcl if {
	combined := [
		{
			"path": "main.tf",
			"contents": {"resource": {"azurerm_key_vault": {"ephemeral": [{"tags": required_tags}]}}},
		},
	]
	msgs := data.terraform_aks.deny with input as combined
	has_msg_containing(msgs, "azurerm_key_vault")
}
