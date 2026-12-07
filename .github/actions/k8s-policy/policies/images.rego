# Images must come from an approved registry and be pinned to a tag or digest.
#
# Override the list from a consumer data file (--data / data-path):
#   k8s_policy:
#     allowed_registries: ["ghcr.io/sparkgeo/**", "123456789012.dkr.ecr.*.amazonaws.com/**"]
# An entry with a "/" is a glob over the repository (host/path, no tag or
# digest; "*" is one path segment, "**" any number). An entry without one is a
# glob over the registry host alone and allows everything on that host.
package main

default allowed_registries := ["ghcr.io/sparkgeo/**", "cgr.dev/chainguard/**", "*.dkr.ecr.*.amazonaws.com/**"]

allowed_registries := data.k8s_policy.allowed_registries if is_array(data.k8s_policy.allowed_registries)

# A malformed override (null, a string) must fail loudly, not switch the rule off.
deny contains msg if {
	override := data.k8s_policy.allowed_registries
	not is_array(override)
	msg := sprintf("data k8s_policy.allowed_registries must be a list of registry patterns, got %v", [override])
}

# Registry host of an image reference. A first path segment that contains a
# "." or ":" (or is "localhost") is a host; anything else is Docker Hub.
registry(image) := host if {
	parts := split(image, "/")
	count(parts) > 1
	host := parts[0]
	looks_like_host(host)
} else := "docker.io"

looks_like_host(h) if contains(h, ".")

looks_like_host(h) if contains(h, ":")

looks_like_host("localhost")

# host/path of an image without tag or digest; Docker Hub names normalised
# (nginx -> docker.io/library/nginx).
repository(image) := repo if {
	parts := split(split(image, "@")[0], "/")
	last := split(parts[count(parts) - 1], ":")[0]
	path := array.concat(array.slice(parts, 0, count(parts) - 1), [last])
	repo := normalise(path)
}

normalise(path) := concat("/", path) if {
	count(path) > 1
	looks_like_host(path[0])
} else := concat("/", array.concat(["docker.io"], path)) if {
	count(path) > 1
} else := concat("/", ["docker.io", "library", path[0]])

registry_allowed(image) if {
	some pattern in allowed_registries
	not contains(pattern, "/")
	glob.match(pattern, ["."], registry(image))
}

registry_allowed(image) if {
	some pattern in allowed_registries
	contains(pattern, "/")
	glob.match(pattern, ["/"], repository(image))
}

pinned(image) if contains(image, "@")

pinned(image) if {
	not contains(image, "@")
	parts := split(image, "/")
	last := parts[count(parts) - 1]
	contains(last, ":")
	tag := split(last, ":")[1]
	tag != "latest"
}

deny contains msg if {
	some c in containers
	not registry_allowed(c.image)
	msg := sprintf("%s: image %q is not from an allowed registry (%s)", [container_subject(c), c.image, concat(", ", allowed_registries)])
}

deny contains msg if {
	some c in containers
	not pinned(c.image)
	msg := sprintf("%s: image %q uses the latest tag or no tag; pin a tag or digest", [container_subject(c), c.image])
}
