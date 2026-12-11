# Shared helpers: locate the pod spec and containers of any workload kind.
package main

# Pod spec for every kind that embeds one (Rollout: Argo Rollouts, same shape
# as a Deployment). Other CRDs are not checked.
pod_spec := input.spec if input.kind == "Pod"

# Kinds with the pod template at spec.template; tags.rego labels the same set.
template_kinds := {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job", "Rollout"}

pod_spec := input.spec.template.spec if input.kind in template_kinds

pod_spec := input.spec.jobTemplate.spec.template.spec if input.kind == "CronJob"

# App containers and init containers are held to the same rules.
containers contains c if some c in pod_spec.containers

containers contains c if some c in pod_spec.initContainers

# Fallbacks keep every message defined: an undefined subject would drop the deny.
subject := sprintf("%s/%s", [input.kind, object.get(input, ["metadata", "name"], object.get(input, ["metadata", "generateName"], "<unnamed>"))])

container_subject(c) := sprintf("%s container %s", [subject, object.get(c, "name", "<unnamed>")])
