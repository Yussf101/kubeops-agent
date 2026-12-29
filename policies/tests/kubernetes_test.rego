package main

import rego.v1

compliant_container := {
	"name": "app",
	"image": "ghcr.io/example/app:1.0.0",
	"securityContext": {
		"runAsNonRoot": true,
		"allowPrivilegeEscalation": false,
		"readOnlyRootFilesystem": true,
		"capabilities": {"drop": ["ALL"]},
	},
	"resources": {
		"requests": {"cpu": "50m", "memory": "64Mi"},
		"limits": {"cpu": "250m", "memory": "256Mi"},
	},
}

compliant_deployment := {
	"apiVersion": "apps/v1",
	"kind": "Deployment",
	"metadata": {"name": "demo-backend", "namespace": "app-demo"},
	"spec": {"template": {"spec": {
		"securityContext": {"runAsNonRoot": true},
		"containers": [compliant_container],
	}}},
}

compliant_pod := {
	"apiVersion": "v1",
	"kind": "Pod",
	"metadata": {"name": "demo-pod", "namespace": "app-demo"},
	"spec": {
		"securityContext": {"runAsNonRoot": true},
		"containers": [compliant_container],
	},
}

compliant_service := {
	"apiVersion": "v1",
	"kind": "Service",
	"metadata": {
		"name": "demo-backend",
		"namespace": "app-demo",
		"labels": {"app.kubernetes.io/component": "backend"},
	},
	"spec": {"type": "ClusterIP", "ports": [{"port": 8000}]},
}

compliant_namespace := {
	"apiVersion": "v1",
	"kind": "Namespace",
	"metadata": {
		"name": "app-demo",
		"labels": {
			"kubeops.io/managed-by": "kubeops-agent",
			"kubeops.io/app-name": "demo",
			"kubeops.io/environment": "dev",
		},
		"annotations": {"kubeops.io/expires-at": "2026-12-30T00:00:00Z"},
	},
}

has_msg_containing(msgs, substr) if {
	some msg in msgs
	contains(lower(msg), lower(substr))
}

test_compliant_deployment_passes if {
	count(deny) == 0 with input as compliant_deployment
}

test_compliant_pod_passes if {
	count(deny) == 0 with input as compliant_pod
}

test_compliant_service_passes if {
	count(deny) == 0 with input as compliant_service
}

test_compliant_namespace_passes if {
	count(deny) == 0 with input as compliant_namespace
}

test_compliant_container_inherits_pod_run_as_non_root if {
	c := json.remove(compliant_container, ["securityContext/runAsNonRoot"])
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0", "value": c}])
	count(deny) == 0 with input as dep
}

test_compliant_digest_pinned_image_passes if {
	img := "ghcr.io/example/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0/image", "value": img}])
	count(deny) == 0 with input as dep
}

test_compliant_registry_port_with_tag_passes if {
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0/image", "value": "localhost:5000/kubeops/backend:1.2.3"}])
	count(deny) == 0 with input as dep
}

test_deny_missing_run_as_non_root_both_levels if {
	c := json.remove(compliant_container, ["securityContext/runAsNonRoot"])
	dep := json.patch(compliant_deployment, [
		{"op": "remove", "path": "/spec/template/spec/securityContext"},
		{"op": "replace", "path": "/spec/template/spec/containers/0", "value": c},
	])
	msgs := deny with input as dep
	has_msg_containing(msgs, "runasnonroot")
}

test_deny_container_run_as_non_root_false_overrides_pod if {
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0/securityContext/runAsNonRoot", "value": false}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "runasnonroot")
}

test_deny_allow_privilege_escalation_true if {
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0/securityContext/allowPrivilegeEscalation", "value": true}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "allowprivilegeescalation")
}

test_deny_allow_privilege_escalation_missing if {
	c := json.remove(compliant_container, ["securityContext/allowPrivilegeEscalation"])
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0", "value": c}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "allowprivilegeescalation")
}

test_deny_capabilities_drop_missing_all if {
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0/securityContext/capabilities/drop", "value": ["NET_RAW"]}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "capabilities.drop")
}

test_deny_read_only_root_filesystem_false if {
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0/securityContext/readOnlyRootFilesystem", "value": false}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "readonlyrootfilesystem")
}

test_deny_read_only_root_filesystem_missing if {
	c := json.remove(compliant_container, ["securityContext/readOnlyRootFilesystem"])
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0", "value": c}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "readonlyrootfilesystem")
}

test_deny_image_latest_tag if {
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0/image", "value": "ghcr.io/example/app:latest"}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "tag")
}

test_deny_image_no_tag_or_digest if {
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0/image", "value": "nginx"}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "tag")
}

test_deny_image_registry_port_no_tag if {
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0/image", "value": "localhost:5000/kubeops/backend"}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "tag")
}

test_deny_image_latest_with_digest if {
	img := "ghcr.io/example/app:latest@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0/image", "value": img}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "latest")
}

test_deny_missing_cpu_request if {
	c := json.remove(compliant_container, ["resources/requests/cpu"])
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0", "value": c}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "requests.cpu")
}

test_deny_missing_memory_request if {
	c := json.remove(compliant_container, ["resources/requests/memory"])
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0", "value": c}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "requests.memory")
}

test_deny_missing_cpu_limit if {
	c := json.remove(compliant_container, ["resources/limits/cpu"])
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0", "value": c}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "limits.cpu")
}

test_deny_missing_memory_limit if {
	c := json.remove(compliant_container, ["resources/limits/memory"])
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0", "value": c}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "limits.memory")
}

test_deny_statefulset_and_daemonset_and_job_and_cronjob if {
	bad_c := json.remove(compliant_container, ["securityContext/readOnlyRootFilesystem"])
	sts := {
		"apiVersion": "apps/v1",
		"kind": "StatefulSet",
		"metadata": {"name": "db"},
		"spec": {"template": {"spec": {"containers": [bad_c]}}},
	}
	ds := {
		"apiVersion": "apps/v1",
		"kind": "DaemonSet",
		"metadata": {"name": "agent"},
		"spec": {"template": {"spec": {"containers": [bad_c]}}},
	}
	job := {
		"apiVersion": "batch/v1",
		"kind": "Job",
		"metadata": {"name": "migrate"},
		"spec": {"template": {"spec": {"containers": [bad_c]}}},
	}
	cj := {
		"apiVersion": "batch/v1",
		"kind": "CronJob",
		"metadata": {"name": "cleanup"},
		"spec": {"jobTemplate": {"spec": {"template": {"spec": {"containers": [bad_c]}}}}},
	}
	count(deny) > 0 with input as sts
	count(deny) > 0 with input as ds
	count(deny) > 0 with input as job
	count(deny) > 0 with input as cj
}

test_deny_init_container_insecure if {
	bad_c := json.remove(compliant_container, ["securityContext/capabilities"])
	dep := json.patch(compliant_deployment, [{"op": "add", "path": "/spec/template/spec/initContainers", "value": [bad_c]}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "capabilities.drop")
}

test_deny_backend_service_load_balancer if {
	svc := json.patch(compliant_service, [{"op": "replace", "path": "/spec/type", "value": "LoadBalancer"}])
	msgs := deny with input as svc
	has_msg_containing(msgs, "clusterip")
}

test_deny_postgres_service_node_port if {
	svc := {
		"apiVersion": "v1",
		"kind": "Service",
		"metadata": {"name": "postgres", "namespace": "app-demo"},
		"spec": {"type": "NodePort", "ports": [{"port": 5432}]},
	}
	msgs := deny with input as svc
	has_msg_containing(msgs, "clusterip")
}

test_deny_component_label_service_load_balancer if {
	svc := {
		"apiVersion": "v1",
		"kind": "Service",
		"metadata": {
			"name": "internal-api",
			"namespace": "app-demo",
			"labels": {"app.kubernetes.io/component": "backend"},
		},
		"spec": {"type": "LoadBalancer", "ports": [{"port": 8000}]},
	}
	msgs := deny with input as svc
	has_msg_containing(msgs, "clusterip")
}

test_allow_frontend_service_load_balancer if {
	svc := {
		"apiVersion": "v1",
		"kind": "Service",
		"metadata": {
			"name": "demo-frontend",
			"namespace": "app-demo",
			"labels": {"app.kubernetes.io/component": "frontend"},
		},
		"spec": {"type": "LoadBalancer", "ports": [{"port": 8080}]},
	}
	count(deny) == 0 with input as svc
}

test_deny_namespace_expires_at_in_labels if {
	ns := json.patch(compliant_namespace, [{"op": "add", "path": "/metadata/labels/kubeops.io~1expires-at", "value": "2026-12-30T00:00:00Z"}])
	msgs := deny with input as ns
	has_msg_containing(msgs, "annotations")
}

test_deny_null_security_context if {
	dep := json.patch(compliant_deployment, [
		{"op": "remove", "path": "/spec/template/spec/securityContext"},
		{"op": "replace", "path": "/spec/template/spec/containers/0/securityContext", "value": null},
	])
	msgs := deny with input as dep
	has_msg_containing(msgs, "runasnonroot")
	has_msg_containing(msgs, "allowprivilegeescalation")
	has_msg_containing(msgs, "capabilities.drop")
	has_msg_containing(msgs, "readonlyrootfilesystem")
}

test_deny_null_capabilities if {
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0/securityContext/capabilities", "value": null}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "capabilities.drop")
}

test_deny_null_resources if {
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0/resources", "value": null}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "requests.cpu")
	has_msg_containing(msgs, "requests.memory")
	has_msg_containing(msgs, "limits.cpu")
	has_msg_containing(msgs, "limits.memory")
}

test_deny_capabilities_add_non_empty if {
	dep := json.patch(compliant_deployment, [{"op": "add", "path": "/spec/template/spec/containers/0/securityContext/capabilities/add", "value": ["SYS_ADMIN"]}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "capabilities.add")
}

test_deny_empty_sha256_digest if {
	dep := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0/image", "value": "nginx@sha256:"}])
	msgs := deny with input as dep
	has_msg_containing(msgs, "tag")
}

test_deny_replicaset_and_ephemeral_container if {
	bad_c := json.remove(compliant_container, ["securityContext/readOnlyRootFilesystem"])
	rs := {
		"apiVersion": "apps/v1",
		"kind": "ReplicaSet",
		"metadata": {"name": "web-rs"},
		"spec": {"template": {"spec": {"containers": [bad_c]}}},
	}
	pod := json.patch(compliant_pod, [{"op": "add", "path": "/spec/ephemeralContainers", "value": [bad_c]}])
	rs_msgs := deny with input as rs
	pod_msgs := deny with input as pod
	has_msg_containing(rs_msgs, "readonlyrootfilesystem")
	has_msg_containing(pod_msgs, "readonlyrootfilesystem")
}
