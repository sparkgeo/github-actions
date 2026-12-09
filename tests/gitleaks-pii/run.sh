#!/usr/bin/env bash
# Checks policies/pii/gitleaks-pii.toml with the pinned gitleaks: generated
# true positives (never committed) are reported under PII-* ids, the
# documented placeholders are not, the default secret rules still apply, and
# the composite's merge with a consuming repo's .gitleaks.toml keeps that
# repo's allowlist. Needs gitleaks (GITLEAKS, default: on PATH), python3, jq.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
RULES="${ROOT}/policies/pii/gitleaks-pii.toml"
GITLEAKS="${GITLEAKS:-gitleaks}"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
scan() {  # <name> <config> <path>; sets rc
  set +e
  "${GITLEAKS}" dir "$3" --config "$2" --report-format json --report-path "${TMP}/$1.json" --no-banner --redact --exit-code 1 > "${TMP}/$1.log" 2>&1
  rc=$?
  set -e
  [ -s "${TMP}/$1.json" ] || echo '[]' > "${TMP}/$1.json"
}
ids() { jq -r '[.[].RuleID] | sort | unique | join(",")' "${TMP}/$1.json"; }

# True positives are generated here so no real-looking value is ever committed
# (the repository's own gitleaks job runs these rules over its history).
python3 - "${TMP}/positives.txt" <<'PY'
import random, sys
random.seed(98)
def luhn(prefix, length):
    while True:
        body = prefix + "".join(str(random.randint(0, 9)) for _ in range(length - len(prefix) - 1))
        total = 0
        for i, ch in enumerate(reversed(body)):
            d = int(ch)
            if i % 2 == 0:
                d = d * 2 - 9 if d * 2 > 9 else d * 2
            total += d
        check = (10 - total % 10) % 10
        n = body + str(check)
        if n not in ("4111111111111111", "4242424242424242"):
            return n
visa, mc, amex = luhn("4", 16), luhn("51", 16), luhn("37", 15)
sin = luhn("13", 9)
lines = [
    "# generated true positives",
    f"card_visa = {visa[:4]} {visa[4:8]} {visa[8:12]} {visa[12:]}",
    f"card_mc = {mc}",
    f"card_amex = {amex[:4]}-{amex[4:10]}-{amex[10:]}",
    f"ssn = {random.randint(100, 899)}-{random.randint(10, 99)}-{random.randint(1000, 9999)}",
    f"sin = {sin[:3]} {sin[3:6]} {sin[6:]}",
    "iban = DE" + "".join(str(random.randint(0, 9)) for _ in range(20)),
    f"phone = +1 604 {random.randint(200, 999)} {random.randint(1000, 9999)}",
    f"phone_uk = +44 20 {random.randint(3000, 3999)} {random.randint(1000, 9999)}",
    "aws = " + "AKIA" + "Q2J7T4XB" + "ZRLM3NPZ",  # assembled so the hook never sees a key; not the AWS docs example (allowlisted by default)
]
open(sys.argv[1], "w").write("\n".join(lines) + "\n")
PY

echo "== positives: every PII rule fires, plus the default aws-access-token rule"
scan pos "${RULES}" "${TMP}/positives.txt"
[ "${rc}" -eq 1 ] || fail "positives rc ${rc}: $(cat "${TMP}/pos.log")"
[ "$(ids pos)" = "PII-CA_SIN,PII-CREDIT_CARD,PII-E164_PHONE,PII-IBAN_CODE,PII-US_SSN,aws-access-token" ] || fail "rule ids: $(ids pos)"
[ "$(jq -r '[.[] | select(.RuleID == "PII-CREDIT_CARD")] | length' "${TMP}/pos.json")" = "3" ] || fail "three card findings"
[ "$(jq -r '[.[] | select(.RuleID == "PII-E164_PHONE")] | length' "${TMP}/pos.json")" = "2" ] || fail "two phone findings"
[ "$(jq -r '[.[] | select(.RuleID | startswith("PII-")) | .Tags[0]] | unique | join(",")' "${TMP}/pos.json")" = "pii" ] || fail "pii tag"
[ "$(jq -r '[.[].Secret] | unique | join(",")' "${TMP}/pos.json")" = "REDACTED" ] || fail "values must be redacted in the report"

echo "== placeholders: no finding"
scan ph "${RULES}" "${HERE}/fixtures/placeholders.txt"
[ "${rc}" -eq 0 ] || fail "placeholders reported: $(jq -c '[.[] | {RuleID, Line: .StartLine}]' "${TMP}/ph.json")"

echo "== near misses: values outside the rule formats are not reported"
scan nm "${RULES}" "${HERE}/fixtures/near-misses.txt"
[ "${rc}" -eq 0 ] || fail "near misses reported: $(jq -c '[.[] | {RuleID, Line: .StartLine}]' "${TMP}/nm.json")"

echo "== merged config: a consuming repo's .gitleaks.toml allowlist survives the merge"
mkdir -p "${TMP}/repo/tests/fixtures"
cp "${TMP}/positives.txt" "${TMP}/repo/tests/fixtures/seed.txt"
cp "${TMP}/positives.txt" "${TMP}/repo/notes.txt"
cat > "${TMP}/repo/.gitleaks.toml" <<'EOT'
[extend]
useDefault = true

[[allowlists]]
description = "synthetic fixtures"
paths = ['''tests/fixtures/''']
EOT
CONFIG_SH="${ROOT}/.github/actions/gitleaks/config.sh"  # the composite's own config step
cfg="$("${CONFIG_SH}" "${TMP}/repo/.gitleaks.toml" "${RULES}" "${TMP}/merged.toml")"
[ "${cfg}" = "${TMP}/merged.toml" ] || fail "config.sh chose ${cfg}"
scan merged "${cfg}" "${TMP}/repo"
[ "${rc}" -eq 1 ] || fail "merged rc ${rc}: $(cat "${TMP}/merged.log")"
[ "$(jq -r '[.[].File] | unique | join(",")' "${TMP}/merged.json")" = "${TMP}/repo/notes.txt" ] || fail "fixture path allowlisted: $(jq -r '[.[].File] | unique' "${TMP}/merged.json")"
[ "$(jq -r '[.[] | select(.RuleID | startswith("PII-"))] | length' "${TMP}/merged.json")" = "8" ] || fail "eight PII findings in notes.txt: $(jq -c '[.[].RuleID]' "${TMP}/merged.json")"
[ "$(jq -r '[.[] | select(.RuleID == "aws-access-token")] | length' "${TMP}/merged.json")" = "1" ] || fail "default secret rule lost in the merge: $(ids merged)"

echo "== no repo config: the PII rules merge onto the default secret rules"
mkdir -p "${TMP}/bare"
cp "${TMP}/positives.txt" "${TMP}/bare/notes.txt"
cfg="$("${CONFIG_SH}" "${TMP}/bare/.gitleaks.toml" "${RULES}" "${TMP}/merged-bare.toml")"
[ "${cfg}" = "${TMP}/merged-bare.toml" ] || fail "config.sh chose ${cfg} without a repo config"
scan bare "${cfg}" "${TMP}/bare"
[ "$(ids bare)" = "PII-CA_SIN,PII-CREDIT_CARD,PII-E164_PHONE,PII-IBAN_CODE,PII-US_SSN,aws-access-token" ] || fail "bare merge rule ids: $(ids bare)"

echo "== repo config that already extends the PII file: used as is, default secret rules kept"
cp "${RULES}" "${TMP}/repo/.gitleaks-pii.toml"
printf '[extend]\npath = ".gitleaks-pii.toml"\n' > "${TMP}/repo/.gitleaks-chain.toml"
cfg="$(cd "${TMP}/repo" && "${CONFIG_SH}" .gitleaks-chain.toml "${RULES}" "${TMP}/merged2.toml" 2> "${TMP}/warn.log")"
[ "${cfg}" = ".gitleaks-chain.toml" ] || fail "chained repo config should be used as is, got ${cfg}"
grep -q '::warning' "${TMP}/warn.log" || fail "no warning for a chained repo config"
(cd "${TMP}/repo" && scan chain "${cfg}" notes.txt)
grep -q 'aws-access-token' <<<"$(ids chain)" || fail "default secret rules lost: $(ids chain)"
grep -q 'PII-CREDIT_CARD' <<<"$(ids chain)" || fail "PII rules lost: $(ids chain)"

echo "== missing extra-config: error, no silent skip"
if "${CONFIG_SH}" "${TMP}/repo/.gitleaks.toml" "${TMP}/nope.toml" "${TMP}/m3.toml" > /dev/null 2> "${TMP}/err.log"; then
  fail "missing extra-config accepted"
fi
grep -q '::error' "${TMP}/err.log" || fail "no error annotation for a missing extra-config"

printf 'title = "empty"\n' > "${TMP}/empty.toml"
if "${CONFIG_SH}" "${TMP}/repo/.gitleaks.toml" "${TMP}/empty.toml" "${TMP}/m6.toml" > /dev/null 2>&1; then
  fail "extra-config without [[rules]] accepted"
fi

echo "== no extra-config: config-path or nothing, as before"
[ "$("${CONFIG_SH}" "${TMP}/repo/.gitleaks.toml" "" "${TMP}/m4.toml")" = "${TMP}/repo/.gitleaks.toml" ] || fail "config-path not passed through"
[ -z "$("${CONFIG_SH}" "${TMP}/absent.toml" "" "${TMP}/m5.toml")" ] || fail "absent config-path should give no --config"

echo "all gitleaks-pii checks passed"
