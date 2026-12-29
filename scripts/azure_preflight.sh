#!/usr/bin/env bash
set -euo pipefail

# Read-only Day 0 Azure for Students preflight check.
# Performs zero write operations and never prints tokens or full tenant/subscription IDs.

CANDIDATE_FALLBACK_REGIONS=(
  francecentral
  westeurope
  northeurope
  swedencentral
  uksouth
  eastus
  eastus2
)

CANDIDATE_VM_SKUS=(
  Standard_B2s
  Standard_B2als_v2
  Standard_B2ms
  Standard_D2als_v6
  Standard_D2s_v3
  Standard_D2as_v5
)

REQUESTED_LOCATION="${1:-}"
if [[ -n "$REQUESTED_LOCATION" && ! "$REQUESTED_LOCATION" =~ ^[a-z0-9-]+$ ]]; then
  echo "ERROR: invalid location slug '$REQUESTED_LOCATION' (expected lowercase alphanumeric and hyphens)." >&2
  exit 2
fi

if [[ $# -gt 1 ]]; then
  echo "USAGE: $0 [location]" >&2
  exit 2
fi

mask_id() {
  local raw="${1:-}"
  local len="${#raw}"
  if (( len == 0 )); then
    printf '%s' "unavailable"
  elif (( len <= 12 )); then
    printf '%s' "****"
  else
    printf '%s...%s' "${raw:0:8}" "${raw:len-4:4}"
  fi
}

require_cmd() {
  local cmd="$1"
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command '$cmd' not found on PATH." >&2
    exit 1
  fi
}

require_cmd az
require_cmd python3

echo "=== KubeOps Agent Day 0 Azure Preflight (Read-Only) ==="

account_json=""
if ! account_json="$(az account show --output json 2>/dev/null)"; then
  echo "ERROR: Azure CLI is not authenticated. Run 'az login' manually and re-run this script." >&2
  exit 1
fi

sub_id=""
tenant_id=""
sub_state=""
sub_name=""
read_account="$(printf '%s' "$account_json" | python3 -c '
import json, sys
data = json.load(sys.stdin)
print(data.get("id", ""))
print(data.get("tenantId", ""))
print(data.get("state", ""))
print(data.get("name", ""))
')"
{
  IFS= read -r sub_id || true
  IFS= read -r tenant_id || true
  IFS= read -r sub_state || true
  IFS= read -r sub_name || true
} <<< "$read_account"

echo "Subscription ID (masked): $(mask_id "$sub_id")"
echo "Tenant ID (masked):       $(mask_id "$tenant_id")"
echo "Subscription Name:        ${sub_name:-unknown}"
echo "Subscription State:       ${sub_state:-unknown}"

if [[ -z "$sub_id" || "$sub_state" != "Enabled" ]]; then
  echo "WARNING: active subscription is missing or not in Enabled state." >&2
fi

echo
echo "--- [1/3] Allowed Locations Policy Check ---"
allowed_regions=()
policy_ok=true
policy_json=""
if policy_json="$(az policy assignment list --disable-scope-strict-match --output json 2>/dev/null)"; then
  parsed_policy="$(printf '%s' "$policy_json" | python3 -c '
import json, sys

try:
    assignments = json.load(sys.stdin)
except Exception:
    sys.exit(0)

found = []
seen = set()
for item in assignments if isinstance(assignments, list) else []:
    params = item.get("parameters") or {}
    if not isinstance(params, dict):
        continue
    for key, obj in params.items():
        if key.lower() == "listofallowedlocations" and isinstance(obj, dict):
            vals = obj.get("value") or []
            if isinstance(vals, list):
                for loc in vals:
                    slug = str(loc).strip().lower()
                    if slug and slug not in seen:
                        seen.add(slug)
                        found.append(slug)

for slug in sorted(found):
    print(slug)
')"
  if [[ -n "$parsed_policy" ]]; then
    while IFS= read -r line; do
      [[ -n "$line" ]] && allowed_regions+=("$line")
    done <<< "$parsed_policy"
    echo "Policy-allowed regions (${#allowed_regions[@]}): ${allowed_regions[*]}"
  else
    echo "No explicit listOfAllowedLocations policy assignment detected; probing common EU/US regions."
  fi
else
  policy_ok=false
  echo "WARNING: unable to read subscription policy assignments; probing common EU/US regions."
fi

if (( ${#allowed_regions[@]} == 0 )); then
  available_locs_raw=""
  if available_locs_raw="$(az account list-locations --query "[].name" --output tsv 2>/dev/null)"; then
    for candidate in "${CANDIDATE_FALLBACK_REGIONS[@]}"; do
      if grep -Fxq "$candidate" <<< "$available_locs_raw"; then
        allowed_regions+=("$candidate")
      fi
    done
    if (( ${#allowed_regions[@]} > 0 )); then
      echo "Fallback reachable regions (${#allowed_regions[@]}): ${allowed_regions[*]}"
    fi
  else
    echo "WARNING: unable to list subscription locations via 'az account list-locations'."
  fi
fi

target_location="$REQUESTED_LOCATION"
region_ok=false
if [[ -z "$target_location" ]]; then
  if (( ${#allowed_regions[@]} > 0 )); then
    target_location="${allowed_regions[0]}"
  else
    target_location="francecentral"
  fi
fi

if (( ${#allowed_regions[@]} > 0 )); then
  for slug in "${allowed_regions[@]}"; do
    if [[ "$slug" == "$target_location" ]]; then
      region_ok=true
      break
    fi
  done
  if [[ "$region_ok" != "true" ]]; then
    echo "WARNING: requested location '$target_location' is NOT in allowed regions (${allowed_regions[*]})."
  fi
elif [[ "$policy_ok" == "true" ]]; then
  region_ok=true
fi

echo "Target location for SKU check: $target_location"

echo
echo "--- [2/3] Unrestricted 2-vCPU VM SKU Availability ($target_location) ---"
unrestricted_skus=()
skus_json=""
if skus_json="$(az vm list-skus --location "$target_location" --resource-type virtualMachines --output json 2>/dev/null)"; then
  sku_report="$(printf '%s' "$skus_json" | python3 -c '
import json, sys

candidates = sys.argv[1:]
try:
    skus = json.load(sys.stdin)
except Exception:
    sys.exit(0)

by_name = {s.get("name", ""): s for s in skus if isinstance(s, dict)}
for name in candidates:
    entry = by_name.get(name)
    if entry is None:
        print(f"MISSING\t{name}\tnot listed in region")
        continue
    restrictions = entry.get("restrictions") or []
    location_blocked = False
    reasons = []
    for r in restrictions:
        rtype = str(r.get("type", ""))
        rcode = str(r.get("reasonCode", ""))
        if rtype == "Location":
            location_blocked = True
        if rcode:
            reasons.append(f"{rtype}:{rcode}")
    zone_info = (entry.get("locationInfo") or [{}])[0]
    zones = set(zone_info.get("zones") or [])
    restricted_zones = set()
    for r in restrictions:
        if r.get("type") == "Zone":
            rinfo = r.get("restrictionInfo") or {}
            restricted_zones.update(rinfo.get("zones") or [])
    all_zones_blocked = bool(zones) and zones.issubset(restricted_zones)
    if location_blocked or all_zones_blocked:
        detail = ",".join(sorted(set(reasons))) or "restricted"
        print(f"RESTRICTED\t{name}\t{detail}")
    elif restrictions:
        detail = ",".join(sorted(set(reasons))) or "partial zone restriction"
        print(f"AVAILABLE_PARTIAL\t{name}\t{detail}")
    else:
        print(f"AVAILABLE\t{name}\tunrestricted")
' "${CANDIDATE_VM_SKUS[@]}")"

  while IFS=$'\t' read -r status sku_name detail; do
    [[ -z "$status" ]] && continue
    printf '  [%-17s] %-20s %s\n' "$status" "$sku_name" "$detail"
    if [[ "$status" == "AVAILABLE" || "$status" == "AVAILABLE_PARTIAL" ]]; then
      unrestricted_skus+=("$sku_name")
    fi
  done <<< "$sku_report"
else
  echo "WARNING: failed to query VM SKUs for '$target_location'."
fi

sku_ok=false
if (( ${#unrestricted_skus[@]} > 0 )); then
  sku_ok=true
  echo "Usable 2-vCPU SKUs (${#unrestricted_skus[@]}): ${unrestricted_skus[*]}"
else
  echo "WARNING: no unrestricted 2-vCPU candidate SKUs found in '$target_location'."
fi

echo
echo "--- [3/3] Entra ID App Registration & Subscription RBAC Check ---"
user_object_id=""
if user_object_id="$(az ad signed-in-user show --query id --output tsv 2>/dev/null)"; then
  echo "Signed-in Entra user ID (masked): $(mask_id "$user_object_id")"
else
  user_object_id=""
  echo "WARNING: unable to read signed-in Entra user via 'az ad signed-in-user show'."
fi

entra_app_allowed="unknown"
auth_policy_val=""
if auth_policy_val="$(az rest --method GET --url "https://graph.microsoft.com/v1.0/policies/authorizationPolicy" --query "defaultUserRolePermissions.allowedToCreateApps" --output tsv 2>/dev/null)"; then
  auth_policy_val="$(printf '%s' "$auth_policy_val" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
  entra_app_allowed="$auth_policy_val"
  echo "Entra defaultUserRolePermissions.allowedToCreateApps: $entra_app_allowed"
else
  entra_app_allowed="denied_or_unreadable"
  echo "WARNING: unable to read Graph authorizationPolicy (allowedToCreateApps)."
fi

rbac_roles_ok=false
roles_json=""
if [[ -n "$user_object_id" && -n "$sub_id" ]]; then
  roles_json="$(az role assignment list --assignee "$user_object_id" --scope "/subscriptions/$sub_id" --include-inherited --query "[].roleDefinitionName" --output json 2>/dev/null || true)"
elif [[ -n "$sub_id" ]]; then
  roles_json="$(az role assignment list --scope "/subscriptions/$sub_id" --query "[].roleDefinitionName" --output json 2>/dev/null || true)"
fi

if [[ -n "$roles_json" ]]; then
  role_summary="$(printf '%s' "$roles_json" | python3 -c '
import json, sys
try:
    roles = json.load(sys.stdin)
except Exception:
    sys.exit(0)
uniq = sorted({str(r) for r in roles if r})
privileged = {"Owner", "User Access Administrator", "Role Based Access Control Administrator"}
has_priv = any(r in privileged for r in uniq)
print("YES" if has_priv else "NO")
print(", ".join(uniq) if uniq else "none")
')"
  has_priv=""
  role_list=""
  {
    IFS= read -r has_priv || true
    IFS= read -r role_list || true
  } <<< "$role_summary"
  echo "Subscription roles detected: ${role_list:-none}"
  if [[ "$has_priv" == "YES" ]]; then
    rbac_roles_ok=true
  fi
else
  echo "WARNING: unable to read subscription role assignments."
fi

echo
echo "--- Preflight Summary ---"
reasons=()
if [[ "$sub_state" != "Enabled" ]]; then
  reasons+=("subscription is not Enabled")
fi
if [[ "$region_ok" != "true" ]]; then
  reasons+=("target location '$target_location' is not verified as allowed")
fi
if [[ "$sku_ok" != "true" ]]; then
  reasons+=("no usable 2-vCPU VM SKU found in '$target_location'")
fi
if [[ "$entra_app_allowed" != "true" ]]; then
  reasons+=("Entra App Registration permission is '$entra_app_allowed'")
fi
if [[ "$rbac_roles_ok" != "true" ]]; then
  reasons+=("Owner/User Access Administrator/RBAC Administrator role not confirmed on subscription")
fi

if (( ${#reasons[@]} == 0 )); then
  echo "Recommended tfvars:"
  echo "  location          = \"$target_location\""
  echo "  node_vm_size      = \"${unrestricted_skus[0]}\""
  echo "  enable_entra_oidc = true"
  echo "PREFLIGHT_VERDICT=PASS"
else
  echo "Fallback triggers:"
  for r in "${reasons[@]}"; do
    echo "  - $r"
  done
  if [[ "$entra_app_allowed" != "true" ]]; then
    echo "Guidance: set enable_entra_oidc = false in infra/bootstrap/terraform.tfvars (or switch to a personal Microsoft account / scoped User-Assigned Managed Identity)."
  fi
  if [[ "$sku_ok" != "true" && ${#allowed_regions[@]} -gt 0 ]]; then
    echo "Guidance: re-run '$0 <other-region>' with one of: ${allowed_regions[*]}"
  fi
  if [[ "$rbac_roles_ok" != "true" ]]; then
    echo "Guidance: confirm the signed-in account has Owner or User Access Administrator on the subscription before applying infra/bootstrap."
  fi
  echo "PREFLIGHT_VERDICT=USE_FALLBACK"
fi
