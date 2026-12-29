package main

import rego.v1

# =============================================================================
# Kubernetes Policy-as-Code (OPA/Rego v1) for conftest:
#   helm template ... | conftest test - --policy policies/kubernetes.rego
# =============================================================================

# Safe coercion helpers so explicit JSON/YAML `null` values never bypass rules.
as_object(obj, key) := val if {
	is_object(obj)
	val := object.get(obj, key, {})
	is_object(val)
} else := {}

as_array(obj, key) := val if {
	is_object(obj)
	val := object.get(obj, key, [])
	is_array(val)
} else := []

as_string(obj, key) := val if {
	is_object(obj)
	val := object.get(obj, key, "")
	is_string(val)
} else := ""

# Extract pod specs from supported workload kinds.
pod_specs contains as_object(as_object(as_object(input, "spec"), "template"), "spec") if {
	input.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet"}
}

pod_specs contains as_object(as_object(as_object(as_object(as_object(input, "spec"), "jobTemplate"), "spec"), "template"), "spec") if {
	input.kind == "CronJob"
}

pod_specs contains as_object(input, "spec") if {
	input.kind == "Pod"
}

# Collect containers, initContainers, and ephemeralContainers with their pod spec.
all_containers contains {"spec": container, "pod_spec": pod_spec} if {
	some pod_spec in pod_specs
	some field in {"containers", "initContainers", "ephemeralContainers"}
	some container in as_array(pod_spec, field)
	is_object(container)
}

is_run_as_non_root(sc, _) if {
	sc.runAsNonRoot == true
}

is_run_as_non_root(sc, pod_sc) if {
	object.get(sc, "runAsNonRoot", null) == null
	pod_sc.runAsNonRoot == true
}

image_ref_parts(img) := {"name_part": parts[0], "has_digest": true} if {
	parts := split(img, "@")
	count(parts) == 2
	regex.match("^sha256:[0-9a-f]{64}$", parts[1])
} else := {"name_part": img, "has_digest": false}

image_tag(name_part) := tag if {
	segments := split(name_part, "/")
	last_segment := segments[count(segments) - 1]
	not contains(last_segment, "@")
	colon_parts := split(last_segment, ":")
	count(colon_parts) == 2
	colon_parts[1] != ""
	tag := colon_parts[1]
}

is_nonempty_resource(val) if {
	val != null
	val != ""
}

is_internal_service(svc) if {
	meta := as_object(svc, "metadata")
	lower(as_string(meta, "name")) in {"backend", "postgres"}
}

is_internal_service(svc) if {
	meta := as_object(svc, "metadata")
	labels := as_object(meta, "labels")
	lower(as_string(labels, "app.kubernetes.io/component")) in {"backend", "postgres"}
}

resource_name := as_string(as_object(input, "metadata"), "name")

# 1) Containers must run as non-root (container-level or inherited from pod).
#    An explicit container-level runAsNonRoot: false always denies.
deny contains msg if {
	some c in all_containers
	sc := as_object(c.spec, "securityContext")
	pod_sc := as_object(c.pod_spec, "securityContext")
	not is_run_as_non_root(sc, pod_sc)
	msg := sprintf("%s/%s container '%s': securityContext.runAsNonRoot must be true.", [input.kind, resource_name, as_string(c.spec, "name")])
}

# 2) Privilege escalation must be explicitly disabled.
deny contains msg if {
	some c in all_containers
	sc := as_object(c.spec, "securityContext")
	object.get(sc, "allowPrivilegeEscalation", null) != false
	msg := sprintf("%s/%s container '%s': securityContext.allowPrivilegeEscalation must be false.", [input.kind, resource_name, as_string(c.spec, "name")])
}

# 3a) All Linux capabilities must be dropped.
deny contains msg if {
	some c in all_containers
	sc := as_object(c.spec, "securityContext")
	caps := as_object(sc, "capabilities")
	drop := as_array(caps, "drop")
	not "ALL" in drop
	msg := sprintf("%s/%s container '%s': securityContext.capabilities.drop must contain 'ALL'.", [input.kind, resource_name, as_string(c.spec, "name")])
}

# 3b) Re-adding Linux capabilities is forbidden.
deny contains msg if {
	some c in all_containers
	sc := as_object(c.spec, "securityContext")
	caps := as_object(sc, "capabilities")
	added := as_array(caps, "add")
	count(added) > 0
	msg := sprintf("%s/%s container '%s': securityContext.capabilities.add must be empty (got %v).", [input.kind, resource_name, as_string(c.spec, "name"), added])
}

# 4) Root filesystem must be read-only.
deny contains msg if {
	some c in all_containers
	sc := as_object(c.spec, "securityContext")
	object.get(sc, "readOnlyRootFilesystem", null) != true
	msg := sprintf("%s/%s container '%s': securityContext.readOnlyRootFilesystem must be true.", [input.kind, resource_name, as_string(c.spec, "name")])
}

# 5) Images must not use the mutable ':latest' tag (even with a digest).
deny contains msg if {
	some c in all_containers
	img := as_string(c.spec, "image")
	parts := image_ref_parts(img)
	image_tag(parts.name_part) == "latest"
	msg := sprintf("%s/%s container '%s': image '%s' must not use mutable ':latest' tag.", [input.kind, resource_name, as_string(c.spec, "name"), img])
}

# 6) Images must declare an explicit tag or valid @sha256: digest (64 hex chars).
deny contains msg if {
	some c in all_containers
	img := as_string(c.spec, "image")
	parts := image_ref_parts(img)
	not parts.has_digest
	not image_tag(parts.name_part)
	msg := sprintf("%s/%s container '%s': image '%s' must specify an explicit tag or @sha256: digest.", [input.kind, resource_name, as_string(c.spec, "name"), img])
}

# 7) Containers must declare explicit CPU and memory requests and limits.
deny contains msg if {
	some c in all_containers
	resources := as_object(c.spec, "resources")
	some section in {"requests", "limits"}
	sec_obj := as_object(resources, section)
	some field in {"cpu", "memory"}
	val := object.get(sec_obj, field, null)
	not is_nonempty_resource(val)
	msg := sprintf("%s/%s container '%s': missing resources.%s.%s.", [input.kind, resource_name, as_string(c.spec, "name"), section, field])
}

# 8) Backend and PostgreSQL services must remain ClusterIP (never public).
deny contains msg if {
	input.kind == "Service"
	is_internal_service(input)
	svc_type := object.get(as_object(input, "spec"), "type", "ClusterIP")
	svc_type != "ClusterIP"
	msg := sprintf("Service/%s: internal service must use type ClusterIP (got '%s').", [resource_name, svc_type])
}

# 9) FinOps TTL timestamps contain ':' which is illegal in Kubernetes labels.
deny contains msg if {
	input.kind == "Namespace"
	labels := as_object(as_object(input, "metadata"), "labels")
	object.get(labels, "kubeops.io/expires-at", null) != null
	msg := sprintf("Namespace/%s: 'kubeops.io/expires-at' must be placed in metadata.annotations, not metadata.labels.", [resource_name])
}
