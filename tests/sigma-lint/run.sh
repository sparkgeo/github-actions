#!/usr/bin/env bash
# Checks the sigma-lint composite's check.py against the fixture rule set:
# one passing rule with a test case, one syntax error (id is not a UUID),
# one rule without a test case; plus malformed and valid test cases of each
# source, an orphan test case, parse errors, duplicate ids, .yaml rules,
# filters, correlations, the review list, conversion and the
# require-test-case switch.
# Needs a virtualenv built from the composite's requirements.txt (SIGMA_ENV,
# created with python3.12 when unset; PyPI access).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
CHECK="${ROOT}/.github/actions/sigma-lint/check.py"
LOCK="${ROOT}/.github/actions/sigma-lint/requirements.txt"
FIX="${HERE}/fixtures"
# fixed date, so the review list does not change as the fixtures age
TODAY=2026-12-08
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT

if [ -z "${SIGMA_ENV:-}" ]; then
  SIGMA_ENV="${TMP}/env"
  "${PYTHON:-python3}" -m venv "${SIGMA_ENV}"
  "${SIGMA_ENV}/bin/python" -m pip install --quiet --disable-pip-version-check --require-hashes --no-deps -r "${LOCK}"
fi
PY="${SIGMA_ENV}/bin/python"
SIGMA="${SIGMA_ENV}/bin/sigma"

fail() { echo "FAIL: $*" >&2; exit 1; }
run() {  # <name> <workdir> [args]; sets rc
  : > "${TMP}/$1.out"
  set +e
  (cd "$2" && GITHUB_OUTPUT="${TMP}/$1.out" GITHUB_STEP_SUMMARY="${TMP}/$1.summary" \
    "${PY}" -I "${CHECK}" --rules-dir rules --tests-dir tests --sigma "${SIGMA}" --today "${TODAY}" \
      --output "${TMP}/$1.json" "${@:3}") > "${TMP}/$1.log" 2>&1
  rc=$?
  set -e
}
errors() { jq -r '.errors | length' "${TMP}/$1.json"; }
copy() { rm -rf "${TMP:?}/$1"; cp -r "${FIX}" "${TMP}/$1"; }
has() { grep -qF -- "$2" "${TMP}/$1.log" || fail "$1: missing '$2': $(cat "${TMP}/$1.log")"; }
TC=2c9d3f2e-6f1a-4f0e-9a7c-1b2c3d4e5f60

echo "== sigma check on the fixtures: the broken rule is a rule error"
set +e
# -x attacktag -x d3_fendtag: those validators download MITRE data; the composite skips them too
(cd "${FIX}" && "${SIGMA}" check -x attacktag -x d3_fendtag -P '*.y*ml' --junitxml "${TMP}/check.xml" rules > "${TMP}/check.log" 2>&1)
check_rc=$?
set -e
[ "${check_rc}" -eq 1 ] || fail "sigma check should exit 1, got ${check_rc}: $(cat "${TMP}/check.log")"
[ -s "${TMP}/check.xml" ] || fail "sigma check wrote no JUnit file: $(cat "${TMP}/check.log")"
grep -q 'classname="SigmaIdentifierError"' "${TMP}/check.xml" || fail "JUnit lacks the identifier error: $(cat "${TMP}/check.xml")"

echo "== fixtures with require-test-case: syntax error + missing test case = 2 errors"
run fx "${FIX}" --junit "${TMP}/check.xml" --require-test-case
[ "${rc}" -eq 1 ] || fail "fixture rc ${rc}: $(cat "${TMP}/fx.log")"
has fx '::error file=rules/broken_rule_without_uuid.yml,title=sigma-lint::rules/broken_rule_without_uuid.yml: SigmaIdentifierError: Sigma rule identifier must be an UUID in rules/broken_rule_without_uuid.yml'
has fx '::error file=rules/aws_console_login_without_mfa.yml,title=sigma-lint::rules/aws_console_login_without_mfa.yml: no test case tests/7d1f0c2a-8b4e-4c6d-9e0f-aa11bb22cc33.yml'
has fx '::warning file=rules/aws_console_login_without_mfa.yml,title=sigma-lint::rules/aws_console_login_without_mfa.yml: last modified 2024-06-01, not changed for over 365 days (review it)'
has fx '::warning file=tests/00000000-0000-4000-8000-000000000000.yml,title=sigma-lint::tests/00000000-0000-4000-8000-000000000000.yml: test case for no rule (orphan)'
[ "$(errors fx)" = "2" ] || fail "error count $(errors fx): $(jq -c .errors "${TMP}/fx.json")"
[ "$(jq -r ".covered[\"rules/aws_iam_admin_policy_attached.yml\"]" "${TMP}/fx.json")" = "stratus:aws.persistence.iam-create-admin-user" ] || fail "covered rule source"
grep -q '^## Sigma lint: 3 rule(s), 0 filter(s), 1 without a test case, 0 conversion failure(s), 1 not modified in 365 days, 2 error(s)' "${TMP}/fx.summary" || fail "summary: $(head -1 "${TMP}/fx.summary")"
grep -q '^| aws | 3 |' "${TMP}/fx.summary" || fail "product count"
[ "$(grep '^missing-test-count=' "${TMP}/fx.out" | cut -d= -f2)" = "1" ] || fail "missing-test-count output"

echo "== rules-dir as ./rules or an absolute path: same result (paths are normalised)"
run dot "${FIX}" --junit "${TMP}/check.xml" --require-test-case --rules-dir ./rules --tests-dir ./tests
[ "$(errors dot)" = "2" ] || fail "./rules errors: $(jq -c .errors "${TMP}/dot.json")"
run abs "${FIX}" --junit "${TMP}/check.xml" --require-test-case --rules-dir "${FIX}/rules" --tests-dir "${FIX}/tests"
[ "$(errors abs)" = "2" ] || fail "absolute rules-dir errors: $(jq -c .errors "${TMP}/abs.json")"

echo "== a junit report with a DTD is refused, not parsed (no entity expansion)"
printf '<?xml version="1.0"?>\n<!DOCTYPE t [<!ENTITY x "y">]>\n<testsuites>&x;</testsuites>\n' > "${TMP}/dtd.xml"
run dtd "${FIX}" --junit "${TMP}/dtd.xml"
{ [ "${rc}" -ne 0 ] && grep -q 'a DTD is not allowed' "${TMP}/dtd.log"; } || fail "dtd rc ${rc}: $(cat "${TMP}/dtd.log")"

echo "== without require-test-case the missing test case is a warning"
run lax "${FIX}" --junit "${TMP}/check.xml"
[ "${rc}" -eq 1 ] || fail "lax rc ${rc}"
[ "$(errors lax)" = "1" ] || fail "lax errors: $(jq -c .errors "${TMP}/lax.json")"
has lax '::warning file=rules/aws_console_login_without_mfa.yml,title=sigma-lint::rules/aws_console_login_without_mfa.yml: no test case'

echo "== malformed test cases are errors with require-test-case, warnings without"
copy bad
rm "${TMP}/bad/rules/broken_rule_without_uuid.yml" "${TMP}/bad/rules/aws_console_login_without_mfa.yml"
printf 'technique: 1098\nsource: manual\nexpect: maybe\n' > "${TMP}/bad/tests/${TC}.yml"
run bad "${TMP}/bad" --require-test-case
[ "${rc}" -eq 1 ] || fail "bad rc ${rc}"
[ "$(errors bad)" = "3" ] || fail "bad errors: $(jq -c .errors "${TMP}/bad.json")"
has bad "::error file=tests/${TC}.yml,title=sigma-lint::tests/${TC}.yml: \"technique\" must be an ATT&CK id such as T1078.004, got \"1098\""
has bad "::error file=tests/${TC}.yml,title=sigma-lint::tests/${TC}.yml: a manual source needs \"steps\""
has bad "::error file=tests/${TC}.yml,title=sigma-lint::tests/${TC}.yml: \"expect\" must be detected or prevented, got \"maybe\""
[ "$(grep '^missing-test-count=' "${TMP}/bad.out" | cut -d= -f2)" = "1" ] || fail "malformed test case must count as missing"
run badlax "${TMP}/bad"
[ "${rc}" -eq 0 ] || fail "badlax rc ${rc}: $(cat "${TMP}/badlax.log")"
has badlax "::warning file=tests/${TC}.yml,title=sigma-lint::tests/${TC}.yml: a manual source needs \"steps\""
for t in 'T1098.03' 'T10980'; do
  printf 'technique: %s\nsource: stratus:x\nexpect: detected\n' "${t}" > "${TMP}/bad/tests/${TC}.yml"
  run badt "${TMP}/bad" --require-test-case
  has badt "got \"${t}\""
done
printf 'technique: T1098.003\nsource: caldera:abc\nexpect: detected\n' > "${TMP}/bad/tests/${TC}.yml"
run bad2 "${TMP}/bad" --require-test-case
has bad2 '"source" must be atomic:<test guid>, stratus:<technique id> or manual, got "caldera:abc"'
printf 'technique: T1098\nsource: atomic:short\nexpect: detected\n' > "${TMP}/bad/tests/${TC}.yml"
run bad3 "${TMP}/bad" --require-test-case
has bad3 'got "atomic:short"'
printf -- '- a list\n' > "${TMP}/bad/tests/${TC}.yml"
run bad4 "${TMP}/bad" --require-test-case
has bad4 "tests/${TC}.yml: must be a mapping with technique, source and expect"
printf 'technique: [\n' > "${TMP}/bad/tests/${TC}.yml"
run bad5 "${TMP}/bad" --require-test-case
has bad5 "tests/${TC}.yml: not valid YAML"
# workflow-command injection through a test-case value: the newline is encoded
printf 'technique: "T1\\n::error::injected"\nsource: stratus:x\nexpect: detected\n' > "${TMP}/bad/tests/${TC}.yml"
run inj "${TMP}/bad" --require-test-case
if grep -q '^::error::injected' "${TMP}/inj.log"; then fail "newline in a message starts a workflow command"; fi
has inj 'got "T1%0A::error::injected"'

echo "== valid sources: atomic with T1098 and prevented, manual with steps, a .yaml test case"
printf 'technique: T1098\nsource: atomic:0b0b0b0b-1c1c-2d2d-3e3e-4f4f4f4f4f4f\nexpect: prevented\n' > "${TMP}/bad/tests/${TC}.yml"
run ok1 "${TMP}/bad" --require-test-case
[ "${rc}" -eq 0 ] || fail "atomic source rc ${rc}: $(cat "${TMP}/ok1.log")"
rm "${TMP}/bad/tests/${TC}.yml"
printf 'technique: T1098.003\nsource: manual\nexpect: detected\nsteps: |\n  Attach the policy.\n' > "${TMP}/bad/tests/${TC}.yaml"
run ok2 "${TMP}/bad" --require-test-case
[ "${rc}" -eq 0 ] || fail "manual .yaml test case rc ${rc}: $(cat "${TMP}/ok2.log")"
[ "$(jq -r '.covered | length' "${TMP}/ok2.json")" = "1" ] || fail "manual source not covered"

echo "== rule parse errors: invalid YAML, not a mapping, no id, not UTF-8, duplicate id; .yaml rules count"
copy parse
rm "${TMP}/parse/rules/broken_rule_without_uuid.yml"
printf 'title: [\n' > "${TMP}/parse/rules/bad_yaml.yml"
printf -- '- a list\n' > "${TMP}/parse/rules/list.yml"
printf 'title: no id\nlogsource: {product: aws}\ndetection: {sel: {a: b}, condition: sel}\n' > "${TMP}/parse/rules/no_id.yml"
printf 'title: \xff\xfe\n' > "${TMP}/parse/rules/latin1.yml"
cp "${FIX}/rules/aws_iam_admin_policy_attached.yml" "${TMP}/parse/rules/copy.yaml"
run parse "${TMP}/parse"
has parse 'rules/bad_yaml.yml: not valid YAML'
has parse 'rules/list.yml: not a Sigma rule mapping'
has parse 'rules/no_id.yml: rule has no id'
has parse 'rules/latin1.yml: not UTF-8 text'
has parse "rules/copy.yaml: id ${TC} is also used by rules/aws_iam_admin_policy_attached.yml"
[ "$(jq -r '.rules | length' "${TMP}/parse.json")" = "4" ] || fail ".yaml rule not counted: $(jq -c .rules "${TMP}/parse.json")"

echo "== dates and logsource shapes: a timestamp date and a list logsource do not crash"
copy shapes
rm "${TMP}/shapes/rules/broken_rule_without_uuid.yml"
sed -i 's/^modified: 2024-06-01$/modified: 2024-06-01 10:00:00/' "${TMP}/shapes/rules/aws_console_login_without_mfa.yml"
sed -i 's/^logsource:$/logsource_old:/; s/^detection:$/logsource: [aws]\ndetection:/' "${TMP}/shapes/rules/aws_iam_admin_policy_attached.yml"
run shapes "${TMP}/shapes"
[ "${rc}" -eq 0 ] || fail "shapes rc ${rc}: $(cat "${TMP}/shapes.log")"
has shapes 'last modified 2024-06-01, not changed for over 365 days'
grep -q '^| unknown | 1 |' "${TMP}/shapes.summary" || fail "list logsource product: $(cat "${TMP}/shapes.summary")"

echo "== splunk conversion: one file per rule id; the broken rule is skipped (already an error)"
run conv "${FIX}" --backend splunk --output-dir "${TMP}/converted"
[ "$(jq -r '.converted | length' "${TMP}/conv.json")" = "2" ] || fail "converted: $(jq -c .converted "${TMP}/conv.json")"
[ "$(jq -r '.failed | length' "${TMP}/conv.json")" = "0" ] || fail "failed: $(jq -c .failed "${TMP}/conv.json")"
grep -qx 'eventSource="iam.amazonaws.com" eventName="AttachUserPolicy" requestParameters.policyArn="arn:aws:iam::aws:policy/AdministratorAccess"' "${TMP}/converted/${TC}.txt" || fail "converted query: $(cat "${TMP}/converted/${TC}.txt")"
[ "$(find "${TMP}/converted" -type f | wc -l)" -eq 2 ] || fail "converted files: $(ls "${TMP}/converted")"
# shellcheck disable=SC2016  # the backticks are literal markdown, not command substitutions
grep -q '^Converted to `splunk`: 2 of 3.' "${TMP}/conv.summary" || fail "conversion summary"

echo "== conversion: same file name in two directories, an unsupported rule, a filter, a correlation"
mkdir -p "${TMP}/cv/rules/a" "${TMP}/cv/rules/b" "${TMP}/cv/tests"
cp "${FIX}/rules/aws_iam_admin_policy_attached.yml" "${TMP}/cv/rules/a/same.yml"
sed 's/2c9d3f2e-6f1a-4f0e-9a7c-1b2c3d4e5f60/3d0e4f3a-7a2b-4a1f-8b3d-2c3d4e5f6a71/; s/AttachUserPolicy/AttachRolePolicy/' \
  "${FIX}/rules/aws_iam_admin_policy_attached.yml" > "${TMP}/cv/rules/b/same.yml"
cat > "${TMP}/cv/rules/unsupported.yml" <<'EOT'
title: Pipe aggregation the backend cannot convert
id: 11111111-2222-4333-8444-555555555555
status: test
logsource: {product: aws, service: cloudtrail}
detection:
  sel: {eventName: Foo}
  timeframe: 5m
  condition: sel | count() by userIdentity.arn > 5
EOT
cat > "${TMP}/cv/rules/exclude_ci.yml" <<'EOT'
title: Exclude the CI role
id: 4a1b2c3d-1111-4222-8333-444455556666
status: test
logsource: {product: aws, service: cloudtrail}
filter:
  rules: [2c9d3f2e-6f1a-4f0e-9a7c-1b2c3d4e5f60]
  selection: {userIdentity.arn: 'arn:aws:iam::123456789012:role/ci'}
  condition: not selection
EOT
cat > "${TMP}/cv/rules/many_admin.yml" <<'EOT'
title: Many admin attachments
id: 5b2c3d4e-2222-4333-8444-555566667777
status: test
correlation:
  type: event_count
  rules: [2c9d3f2e-6f1a-4f0e-9a7c-1b2c3d4e5f60]
  group-by: [userIdentity.arn]
  timespan: 1h
  condition: {gte: 3}
EOT
run cv "${TMP}/cv" --backend splunk --output-dir "${TMP}/cv-out"
O="${TMP}/cv-out"
grep -q 'AttachUserPolicy.*NOT userIdentity.arn="arn:aws:iam::123456789012:role/ci"' "${O}/${TC}.txt" || fail "filter not applied: $(cat "${O}/${TC}.txt")"
grep -q 'AttachRolePolicy' "${O}/3d0e4f3a-7a2b-4a1f-8b3d-2c3d4e5f6a71.txt" || fail "second same-name rule overwritten"
grep -q 'stats count as event_count' "${O}/5b2c3d4e-2222-4333-8444-555566667777.txt" || fail "correlation: $(cat "${O}/5b2c3d4e-2222-4333-8444-555566667777.txt" 2>&1)"
[ ! -e "${O}/4a1b2c3d-1111-4222-8333-444455556666.txt" ] || fail "a filter must not be converted on its own"
[ ! -e "${O}/11111111-2222-4333-8444-555555555555.txt" ] || fail "failed conversion must leave no file"
has cv 'rules/unsupported.yml: conversion to splunk failed: '
[ "$(jq -r '.failed | join(",")' "${TMP}/cv.json")" = "rules/unsupported.yml" ] || fail "failed: $(jq -c .failed "${TMP}/cv.json")"
[ "$(jq -r '.filters | join(",")' "${TMP}/cv.json")" = "rules/exclude_ci.yml" ] || fail "filters: $(jq -c .filters "${TMP}/cv.json")"
if jq -r '.errors[]' "${TMP}/cv.json" | grep -q 'exclude_ci.yml: no test case'; then fail "a filter needs no test case"; fi

echo "== missing rules directory is an error; empty one passes"
mkdir -p "${TMP}/none"
run none "${TMP}/none"
[ "${rc}" -eq 1 ] || fail "missing rules dir"
has none 'rules directory rules does not exist'
mkdir -p "${TMP}/none/rules"
run empty "${TMP}/none" --backend splunk --output-dir "${TMP}/empty-out"
[ "${rc}" -eq 0 ] || fail "empty rules dir rc ${rc}: $(cat "${TMP}/empty.log")"
[ "$(grep '^converted-count=' "${TMP}/empty.out" | cut -d= -f2)" = "0" ] || fail "empty converted-count"

echo "all sigma-lint checks passed"
