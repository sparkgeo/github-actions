"""Send an `inspect --json` result to the Snyk analysis API and write the
response as `scan --json` would, without starting any MCP server.

`scan` starts the servers in the process that holds SNYK_TOKEN, where a
server could read it from its parent; this step reads descriptions an
earlier token-free `inspect` collected. Runs in the scanner's venv.

Usage: analyze.py <inspect.json> <scan.json>
"""

import argparse
import asyncio
import json
import sys

from agent_scan.cli import add_common_arguments
from agent_scan.models.inspect import InspectedPath
from agent_scan.utils import suppress_stdout
from agent_scan.verify_api import analyze_machine
from agent_scan.version import version_info


def main(src, dst):
    with open(src) as handle:
        paths = [InspectedPath.model_validate(value) for value in json.load(handle).values()]
    defaults = argparse.ArgumentParser()
    add_common_arguments(defaults)  # the scanner's own default analysis URL
    with suppress_stdout():
        response = asyncio.run(analyze_machine(paths, analysis_url=defaults.get_default("analysis_url"), identifier=None,
                                               scan_context={"cli_version": version_info}))
    with open(dst, "w") as handle:
        json.dump(response.model_dump(mode="json", exclude_none=True), handle, indent=2)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
