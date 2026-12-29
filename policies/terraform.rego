package main

import rego.v1

# =============================================================================
# Terraform Policy-as-Code (OPA/Rego v1) for conftest.
# Supports:
#   - Terraform plan JSON (terraform show -json tfplan) via input.resource_changes
#   - Single HCL2 file (conftest test --parser hcl2) via input.resource
#   - Combined HCL2 directory (conftest test --combine --parser hcl2)
#     with resolution of "${var.<name>}" defaults and "${local.<name>}".
# =============================================================================

required_finops_tags := {"project", "managed_by", "environment"}

tagged_resource_types := {
	"azurerm_resource_group",
	"azurerm_kubernetes_cluster",
	"azurerm_container_registry",
	"azurerm_storage_account",
	"azurerm_key_vault",
}

is_delete_only(actions) if {
	actions == ["delete"]
}

to_obj_list(val) := val if {
	is_array(val)
} else := [val] if {
	is_object(val)
} else := []

first_obj(val) := val if {
	is_object(val)
} else := val[0] if {
	is_array(val)
	count(val) > 0
	is_object(val[0])
} else := {}

# Collect HCL2 document objects from single-file or --combine array inputs.
hcl_docs contains entry.contents if {
	is_array(input)
	some entry in input
	is_object(entry)
	is_object(object.get(entry, "contents", null))
}

hcl_docs contains entry if {
	is_array(input)
	some entry in input
	is_object(entry)
	not is_object(object.get(entry, "contents", null))
}

hcl_docs contains input if {
	is_object(input)
}

var_defaults[name] := val if {
	some doc in hcl_docs
	vars := object.get(doc, "variable", {})
	is_object(vars)
	some name, raw in vars
	cfg := first_obj(raw)
	val := object.get(cfg, "default", null)
	val != null
}

local_values[name] := val if {
	some doc in hcl_docs
	raw_locals := object.get(doc, "locals", null)
	some block in to_obj_list(raw_locals)
	is_object(block)
	some name, val in block
}

resolve_value(val) := var_defaults[var_name] if {
	is_string(val)
	startswith(val, "${var.")
	endswith(val, "}")
	var_name := trim_suffix(trim_prefix(val, "${var."), "}")
	var_defaults[var_name] != null
} else := local_values[local_name] if {
	is_string(val)
	startswith(val, "${local.")
	endswith(val, "}")
	local_name := trim_suffix(trim_prefix(val, "${local."), "}")
	local_values[local_name] != null
} else := local_values[local_name] if {
	is_string(val)
	matches := regex.find_all_string_submatch_n(`^\$\{merge\(local\.([A-Za-z0-9_-]+),`, val, 1)
	count(matches) == 1
	local_name := matches[0][1]
	is_object(local_values[local_name])
} else := val

# Normalize plan JSON resources (skipping delete-only actions with null after).
resources contains {"address": rc.address, "type": rc.type, "after": rc.change.after} if {
	is_object(input)
	some rc in input.resource_changes
	rc.change.after != null
	not is_delete_only(rc.change.actions)
}

# Normalize HCL2 resources across single-file and --combine inputs.
resources contains {"address": sprintf("%s.%s", [rtype, rname]), "type": rtype, "after": rcfg} if {
	some doc in hcl_docs
	res_map := object.get(doc, "resource", {})
	is_object(res_map)
	some rtype, rmap in res_map
	is_object(rmap)
	some rname, raw in rmap
	some rcfg in to_obj_list(raw)
	is_object(rcfg)
}

# Return nested block(s) uniformly as an array regardless of HCL2 object vs plan JSON list.
block_list(obj, key) := to_obj_list(object.get(obj, key, null))

has_valid_tag(tags, tag) if {
	is_object(tags)
	val := resolve_value(object.get(tags, tag, null))
	val != null
	val != ""
}

# 1a) AKS must stay on the Free tier.
deny contains msg if {
	some r in resources
	r.type == "azurerm_kubernetes_cluster"
	tier := resolve_value(object.get(r.after, "sku_tier", null))
	tier != "Free"
	msg := sprintf("%s: sku_tier must be 'Free' (got %v).", [r.address, tier])
}

# 1b) AKS default node pool must not exceed 1 node.
deny contains msg if {
	some r in resources
	r.type == "azurerm_kubernetes_cluster"
	pools := block_list(r.after, "default_node_pool")
	count(pools) == 0
	msg := sprintf("%s: default_node_pool with node_count <= 1 is required.", [r.address])
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_kubernetes_cluster"
	some pool in block_list(r.after, "default_node_pool")
	nc := resolve_value(object.get(pool, "node_count", null))
	not is_number(nc)
	msg := sprintf("%s: default_node_pool.node_count must be explicitly set to <= 1.", [r.address])
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_kubernetes_cluster"
	some pool in block_list(r.after, "default_node_pool")
	nc := resolve_value(object.get(pool, "node_count", null))
	is_number(nc)
	nc > 1
	msg := sprintf("%s: default_node_pool.node_count must be <= 1 (got %v).", [r.address, nc])
}

# 1c) AKS must enforce a supported NetworkPolicy engine (calico or cilium).
deny contains msg if {
	some r in resources
	r.type == "azurerm_kubernetes_cluster"
	profiles := block_list(r.after, "network_profile")
	count(profiles) == 0
	msg := sprintf("%s: network_profile.network_policy must be 'calico' or 'cilium'.", [r.address])
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_kubernetes_cluster"
	some profile in block_list(r.after, "network_profile")
	np := resolve_value(object.get(profile, "network_policy", null))
	not np in {"calico", "cilium"}
	msg := sprintf("%s: network_profile.network_policy must be 'calico' or 'cilium' (got %v).", [r.address, np])
}

# 2) ACR admin user must be disabled.
deny contains msg if {
	some r in resources
	r.type == "azurerm_container_registry"
	admin := resolve_value(object.get(r.after, "admin_enabled", null))
	admin != false
	msg := sprintf("%s: admin_enabled must be false (got %v).", [r.address, admin])
}

# 3) Key Vault must retain soft-deleted secrets >= 7 days and use RBAC authorization.
deny contains msg if {
	some r in resources
	r.type == "azurerm_key_vault"
	days := resolve_value(object.get(r.after, "soft_delete_retention_days", null))
	not is_number(days)
	msg := sprintf("%s: soft_delete_retention_days must be set to >= 7.", [r.address])
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_key_vault"
	days := resolve_value(object.get(r.after, "soft_delete_retention_days", null))
	is_number(days)
	days < 7
	msg := sprintf("%s: soft_delete_retention_days must be >= 7 (got %v).", [r.address, days])
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_key_vault"
	rbac := resolve_value(object.get(r.after, "rbac_authorization_enabled", null))
	rbac != true
	msg := sprintf("%s: rbac_authorization_enabled must be true (got %v).", [r.address, rbac])
}

# 4) Required FinOps tags on core Azure resources.
deny contains msg if {
	some r in resources
	r.type in tagged_resource_types
	tags := resolve_value(object.get(r.after, "tags", {}))
	some tag in required_finops_tags
	not has_valid_tag(tags, tag)
	msg := sprintf("%s: missing required FinOps tag '%s'.", [r.address, tag])
}

# 5) Storage account hardening for remote tfstate (Entra RBAC only, TLS 1.2, versioning, firewall Deny).
deny contains msg if {
	some r in resources
	r.type == "azurerm_storage_account"
	shared_key := resolve_value(object.get(r.after, "shared_access_key_enabled", null))
	shared_key != false
	msg := sprintf("%s: shared_access_key_enabled must be false (got %v).", [r.address, shared_key])
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_storage_account"
	tls := resolve_value(object.get(r.after, "min_tls_version", null))
	tls != "TLS1_2"
	msg := sprintf("%s: min_tls_version must be 'TLS1_2' (got %v).", [r.address, tls])
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_storage_account"
	props := block_list(r.after, "blob_properties")
	count(props) == 0
	msg := sprintf("%s: blob_properties.versioning_enabled must be true.", [r.address])
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_storage_account"
	some prop in block_list(r.after, "blob_properties")
	resolve_value(object.get(prop, "versioning_enabled", null)) != true
	msg := sprintf("%s: blob_properties.versioning_enabled must be true.", [r.address])
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_storage_account"
	rules := block_list(r.after, "network_rules")
	count(rules) == 0
	msg := sprintf("%s: network_rules.default_action must be 'Deny'.", [r.address])
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_storage_account"
	some rule in block_list(r.after, "network_rules")
	action := resolve_value(object.get(rule, "default_action", null))
	action != "Deny"
	msg := sprintf("%s: network_rules.default_action must be 'Deny' (got %v).", [r.address, action])
}

# 6) Subscription FinOps budget cap (<= $5/month for Azure for Students).
deny contains msg if {
	some r in resources
	r.type == "azurerm_consumption_budget_subscription"
	amount := resolve_value(object.get(r.after, "amount", null))
	not is_number(amount)
	msg := sprintf("%s: budget amount must be explicitly set to <= 5 USD/month.", [r.address])
}

deny contains msg if {
	some r in resources
	r.type == "azurerm_consumption_budget_subscription"
	amount := resolve_value(object.get(r.after, "amount", null))
	is_number(amount)
	amount > 5
	msg := sprintf("%s: budget amount must be <= 5 USD/month (got %v).", [r.address, amount])
}
