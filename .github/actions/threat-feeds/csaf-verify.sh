#!/usr/bin/env bash
# Verifies CISA CSAF advisories against the pinned CISA CSAF signing key (#313).
#   csaf-verify.sh keyring <gnupg-home>
#     Imports cisa-csaf-signing-key.asc into a new, empty <gnupg-home> and
#     fails unless the keyring then holds exactly the pinned key.
#   csaf-verify.sh verify <gnupg-home> <document> <signature>
#     Exits 0 only when <signature> is a good signature on <document> by the
#     pinned key. Any other outcome (bad, unknown key, error) exits 1.
# Fingerprint sources: https://www.cisa.gov/sites/default/files/csaf/provider-metadata.json
# (public_openpgp_keys) and the key file published beside it
# (https://www.cisa.gov/sites/default/files/csaf/cisacsafsigning_public.asc).
set -euo pipefail
FPR=144AED0A57BE7D4AE835D9D8CAC5AC4F74164B17
KEY="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/cisa-csaf-signing-key.asc"

case "${1:-}" in
  keyring)
    [ "$#" -eq 2 ] || { echo "usage: $0 keyring <gnupg-home>" >&2; exit 2; }
    mkdir -p "$2"; chmod 700 "$2"
    gpg --homedir "$2" --batch --quiet --import "${KEY}" 2>/dev/null
    pubs="$(gpg --homedir "$2" --batch --with-colons --list-keys 2>/dev/null \
      | awk -F: '$1=="pub"{p=1; next} p && $1=="fpr"{print $10; p=0}')"
    if [ "${pubs}" != "${FPR}" ]; then
      echo "::error title=threat-feeds advisories::pinned CSAF key file does not hold exactly ${FPR} (got: ${pubs//$'\n'/ })"
      exit 1
    fi
    ;;
  verify)
    [ "$#" -eq 4 ] || { echo "usage: $0 verify <gnupg-home> <document> <signature>" >&2; exit 2; }
    status="$(gpg --homedir "$2" --batch --no-auto-key-retrieve --status-fd 1 \
      --verify "$4" "$3" 2>/dev/null)" || exit 1
    # VALIDSIG's last field is the primary key's fingerprint.
    grep -qE "^\[GNUPG:\] VALIDSIG .* ${FPR}\$" <<< "${status}"
    ;;
  *) echo "usage: $0 keyring <gnupg-home> | verify <gnupg-home> <document> <signature>" >&2; exit 2 ;;
esac
