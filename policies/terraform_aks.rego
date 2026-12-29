package terraform_aks

import rego.v1

# =============================================================================
# Ephemeral AKS stack boundary policy (OPA/Rego v1) for conftest.
# Supports single HCL2 file, --combine HCL2 directory, and tfplan.json.
#
# Key Vault belongs strictly in persistent infra/bootstrap/, never in
# disposable infra/aks/, so teardown never deletes or collides on Key Vaults.
# =============================================================================

is_delete_only(actions) if {
	actions == ["delete"]
}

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

deny contains msg if {
	is_object(input)
	some rc in input.resource_changes
	rc.type == "azurerm_key_vault"
	rc.change.after != null
	not is_delete_only(rc.change.actions)
	msg := sprintf("%s: azurerm_key_vault must live in persistent infra/bootstrap/, not ephemeral infra/aks/.", [rc.address])
}

deny contains msg if {
	some doc in hcl_docs
	res_map := object.get(doc, "resource", {})
	is_object(res_map)
	kv_map := object.get(res_map, "azurerm_key_vault", {})
	is_object(kv_map)
	some name, _ in kv_map
	msg := sprintf("azurerm_key_vault.%s: azurerm_key_vault must live in persistent infra/bootstrap/, not ephemeral infra/aks/.", [name])
}
