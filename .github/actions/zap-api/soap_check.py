"""Fail before a SOAP scan whose WSDL endpoints are not at target-url's origin.

zap-api-scan.py ignores -O for SOAP: it imports the WSDL, sends requests to
every soap:address it names, and active-scans that host. A WSDL that names
production would point the attack payloads there, so check it first.

Usage: soap_check.py <target-url> <WSDL URL or file>
"""

import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET


def origin(url):
    p = urllib.parse.urlsplit(url)
    host = p.hostname or ""
    if p.port and (p.scheme.lower(), p.port) not in (("http", 80), ("https", 443)):
        host = f"{host}:{p.port}"
    return f"{p.scheme.lower()}://{host}"


def fail(msg):
    sys.exit(f"::error title=zap-api::{msg}")


def main(target, spec):
    want = origin(target)
    try:
        if spec.startswith(("http://", "https://")):
            if origin(spec) != want:
                fail(f"a SOAP spec-url must be at target-url's origin {want}, not {origin(spec)}")
            with urllib.request.urlopen(spec, timeout=30) as response:  # noqa: S310 (http(s) only, checked above)
                data = response.read()
        else:
            with open(spec, "rb") as handle:
                data = handle.read()
        root = ET.fromstring(data)
    except (OSError, ValueError, ET.ParseError) as err:
        fail(f"cannot read the WSDL {spec}: {err}")
    locations = [e.get("location") for e in root.iter()
                 if e.tag.rsplit("}", 1)[-1] == "address" and e.get("location")]
    if not locations:
        fail(f"the WSDL {spec} names no soap:address endpoint")
    elsewhere = sorted({loc for loc in locations if origin(loc) != want})
    if elsewhere:
        fail(f"the WSDL sends requests to {', '.join(elsewhere)}, not to target-url's origin {want}; "
             "ZAP scans the WSDL's endpoints (it ignores -O for SOAP), so point them at the environment to scan")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
