#!/usr/bin/env bash
# Verifies CISA CSAF advisories against the pinned CISA CSAF signing key (#313).
#   csaf-verify.sh keyring <gnupg-home>
#     Imports cisa-csaf-signing-key.asc into a new, empty <gnupg-home> and
#     fails unless the keyring then holds exactly the pinned key.
#   csaf-verify.sh verify <gnupg-home> <document> <signature>
#     Exits 0 only when <signature> is a good signature on <document> by the
#     pinned key, and that key is neither expired nor revoked. Any other
#     outcome (bad, unknown key, expired, revoked, error) exits 1 and prints
#     gpg's status keywords on stderr: NO_PUBKEY on every document usually
#     means CISA rotated its key (see CONTRIBUTING).
#   csaf-verify.sh known-bad <document> <path>
#     Exits 0 when csaf-known-bad.txt lists <path> with the SHA-256 of
#     <document>'s exact bytes, and prints the listed reason (#332).
# Fingerprint sources: https://www.cisa.gov/sites/default/files/csaf/provider-metadata.json
# (public_openpgp_keys) and the key file published beside it
# (https://www.cisa.gov/sites/default/files/csaf/cisacsafsigning_public.asc).
set -euo pipefail
# CSAF_VERIFY_FPR, CSAF_VERIFY_KEY and CSAF_KNOWN_BAD exist for tests/threat-feeds/run.sh only.
FPR="${CSAF_VERIFY_FPR:-144AED0A57BE7D4AE835D9D8CAC5AC4F74164B17}"
KEY="${CSAF_VERIFY_KEY:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/cisa-csaf-signing-key.asc}"
KNOWN_BAD="${CSAF_KNOWN_BAD:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/csaf-known-bad.txt}"

case "${1:-}" in
  keyring)
    [ "$#" -eq 2 ] || { echo "usage: $0 keyring <gnupg-home>" >&2; exit 2; }
    mkdir -p "$2"; chmod 700 "$2"
    gpg --homedir "$2" --batch --quiet --import "${KEY}" 2>/dev/null || true
    pubs="$(gpg --homedir "$2" --batch --with-colons --list-keys 2>/dev/null \
      | awk -F: '$1=="pub"{p=1; next} p && $1=="fpr"{print $10; p=0}')" || true
    if [ "${pubs}" != "${FPR}" ]; then
      echo "::error title=threat-feeds advisories::pinned CSAF key file does not hold exactly ${FPR} (got: ${pubs//$'\n'/ })"
      exit 1
    fi
    ;;
  verify)
    [ "$#" -eq 4 ] || { echo "usage: $0 verify <gnupg-home> <document> <signature>" >&2; exit 2; }
    rc=0
    status="$(gpg --homedir "$2" --batch --no-auto-key-retrieve --status-fd 1 \
      --verify "$4" "$3" 2>/dev/null)" || rc=$?
    # GOODSIG: good and the key is neither expired (EXPKEYSIG) nor revoked
    # (REVKEYSIG). VALIDSIG's last field is the primary key's fingerprint.
    if [ "${rc}" -eq 0 ] \
      && ! grep -qE '^\[GNUPG:\] (BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG) ' <<< "${status}" \
      && grep -qE '^\[GNUPG:\] GOODSIG ' <<< "${status}" \
      && grep -qE "^\[GNUPG:\] VALIDSIG .* ${FPR}\$" <<< "${status}"; then
      exit 0
    fi
    echo "gpg: $(grep -oE '^\[GNUPG:\] [A-Z_]+' <<< "${status}" | cut -d' ' -f2 | sort -u | paste -sd' ' -) (rc ${rc})" >&2
    exit 1
    ;;
  known-bad)
    [ "$#" -eq 3 ] || { echo "usage: $0 known-bad <document> <path>" >&2; exit 2; }
    [ -f "${KNOWN_BAD}" ] || exit 1
    sum="$(sha256sum < "$2" | cut -d' ' -f1)"
    # The reason is printed as written (no field rebuild); a CRLF list still matches.
    tr -d '\r' < "${KNOWN_BAD}" | awk -v sum="${sum}" -v path="$3" \
      '$1 == sum && $2 == path { sub(/^[^ \t]+[ \t]+[^ \t]+[ \t]*/, ""); print; found = 1; exit } END { exit !found }' 
    ;;
  *) echo "usage: $0 keyring <gnupg-home> | verify <gnupg-home> <document> <signature> | known-bad <document> <path>" >&2; exit 2 ;;
esac
