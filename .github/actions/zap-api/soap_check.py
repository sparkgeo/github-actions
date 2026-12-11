"""Fail before a SOAP scan whose WSDL endpoints are not at target-url's origin.

zap-api-scan.py ignores -O for SOAP: it imports the WSDL, sends requests to
every soap:address it names, and active-scans that host. A WSDL that names
production would point the attack payloads there, so check it first.

Usage: soap_check.py <target-url> <WSDL URL or file>
"""

import os
import sys
import tempfile
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import xml.parsers.expat

MAX_BYTES = 10 * 1024 * 1024


def origin(url):
    p = urllib.parse.urlsplit(url)
    host = p.hostname or ""
    if p.port and (p.scheme.lower(), p.port) not in (("http", 80), ("https", 443)):
        host = f"{host}:{p.port}"
    return f"{p.scheme.lower()}://{host}"


def fail(msg):
    sys.exit(f"::error title=zap-api::{msg}")


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # A redirect could leave target-url's origin after the check: a 3xx is an HTTPError instead.
    def redirect_request(self, *args):
        return None


def parse_xml(data):
    """ElementTree root of data; a DTD is refused, so no entity is declared or expanded."""
    def refuse(*_):
        raise ValueError("a DTD is not allowed")
    p = xml.parsers.expat.ParserCreate()
    p.StartDoctypeDeclHandler = refuse
    p.Parse(data, True)
    return ET.fromstring(data)


def main(target, spec):
    want = origin(target)
    try:
        if spec.startswith(("http://", "https://")):
            if origin(spec) != want:
                fail(f"a SOAP spec-url must be at target-url's origin {want}, not {origin(spec)}")
            with urllib.request.build_opener(_NoRedirect).open(spec, timeout=30) as response:  # noqa: S310 (http(s) only, checked above)
                data = response.read(MAX_BYTES + 1)
        else:
            with open(_contained(spec), "rb") as handle:
                data = handle.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            fail(f"the WSDL {spec} is larger than {MAX_BYTES // (1024 * 1024)} MB")
        root = parse_xml(data)
    except (OSError, ValueError, ET.ParseError, xml.parsers.expat.ExpatError) as err:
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
