#!/usr/bin/env bash
# Validates runtime-sensor rules before deploy (issue #16). Inputs via env:
# SENSOR (falco|tetragon), RULES_DIR, FALCO_IMAGE, ALLOW_ENFORCEMENT,
# KUBECONFORM (binary path), SCHEMA_DIR.
#
# falco:    every *.yaml / *.yml under RULES_DIR is loaded after the image's
#           default falco_rules.yaml with `falco --validate`, so custom rules
#           may use its macros and lists. No kernel driver is needed.
# tetragon: TracingPolicy / TracingPolicyNamespaced files are checked with
#           kubeconform against schemas generated from the Tetragon CRDs
#           (policies/tetragon/schemas), and any enforcement action (Sigkill, Override, NotifyEnforcer,
#           Signal, Set) fails unless ALLOW_ENFORCEMENT is true (Advanced tier: needs a Step 40
#           emulation test and a kill switch first).
set -euo pipefail

if [ ! -d "${RULES_DIR}" ]; then
  echo "::warning title=sensor-rules-lint::rules-dir ${RULES_DIR} does not exist; only the sensor's default rules will be deployed"
  exit 0
fi
mapfile -t files < <(find "${RULES_DIR}" -type f \( -name '*.yaml' -o -name '*.yml' \) 2>/dev/null | sort)
if [ "${#files[@]}" -eq 0 ]; then
  echo "::notice title=sensor-rules-lint::no rules files under ${RULES_DIR}; nothing to validate"
  exit 0
fi

case "${SENSOR}" in
  falco)
    abs="$(cd "${RULES_DIR}" && pwd)"
    args=(-V /etc/falco/falco_rules.yaml)
    for f in "${files[@]}"; do args+=(-V "/rules/${f#"${RULES_DIR%/}/"}"); done
    set +e
    out="$(docker run --rm -v "${abs}:/rules:ro" "${FALCO_IMAGE}" falco "${args[@]}" 2>&1)"
    rc=$?
    set -e
    echo "${out}"
    if [ "${rc}" -ne 0 ]; then
      err="$(grep -m1 -E 'LOAD_ERR|Error|error' <<< "${out}" || echo "falco --validate exited ${rc}")"
      echo "::error title=sensor-rules-lint (falco)::${err}"
      exit 1
    fi
    ;;
  tetragon)
    rc=0
    "${KUBECONFORM}" -strict -summary -output text \
      -schema-location "${SCHEMA_DIR}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json" "${files[@]}" || rc=1
    if [ "${ALLOW_ENFORCEMENT}" != "true" ]; then
      # Actions that kill, override a return value, signal the process or set
      # an argument value. The
      # YAML is parsed (flow style, quotes, comments, anchors and block
      # scalars all count). Without PyYAML the check fails: a line match
      # misses block scalars, so it cannot prove there is no enforcement.
      set +e
      hits="$(python3 -I - "${files[@]}" <<'PY'
import sys
ENFORCE = {"sigkill", "override", "notifyenforcer", "signal", "set"}
try:
    import yaml
except ImportError:
    sys.exit("PyYAML is not importable by python3 -I")
for path in sys.argv[1:]:
    text = open(path, encoding="utf-8").read()
    seen = set()
    def walk(node):
        if id(node) in seen:
            return
        seen.add(id(node))
        if isinstance(node, yaml.MappingNode):
            for k, v in node.value:
                # Block scalars keep a trailing newline; case is not trusted either.
                if isinstance(k, yaml.ScalarNode) and k.value == "action" and isinstance(v, yaml.ScalarNode) and v.value.strip().lower() in ENFORCE:
                    print(f"{path}:{k.start_mark.line + 1}:{v.value.strip()}")
                walk(k)
                walk(v)
        elif isinstance(node, yaml.SequenceNode):
            for v in node.value:
                walk(v)
    try:
        for doc in yaml.compose_all(text, Loader=yaml.SafeLoader):
            if doc is not None:
                walk(doc)
    except yaml.YAMLError as e:
        print(f"{path}:1:unparseable YAML ({str(e).splitlines()[0]})")
PY
)"
      prc=$?
      set -e
      if [ "${prc}" -ne 0 ]; then
        echo "::error title=sensor-rules-lint (tetragon)::could not check the policies for enforcement actions (python3 exit ${prc}; PyYAML is required); refusing to pass"
        rc=1
      fi
      while IFS=: read -r file line action; do
        [ -n "${file}" ] || continue
        echo "::error file=${file},line=${line},title=sensor-rules-lint (tetragon)::enforcement action ${action} is Advanced tier only; set allow-enforcement after a Step 40 emulation test"
        rc=1
      done <<< "${hits}"
    fi
    exit "${rc}"
    ;;
  *)
    echo "::error title=sensor-rules-lint::sensor must be falco or tetragon, got '${SENSOR}'"
    exit 1
    ;;
esac
