"""Stand-in for the strix CLI in the dast-strix.yml CI job (issue #188).

Checks that the strix composite called it the way the real Strix 1.8.0 needs
(headless, its own settings file, telemetry off, a digest-pinned image, a
sandbox network), checks that network's egress allowlist from a container,
then writes a recorded run (fixtures/run) into ./strix_runs and exits 2, as
Strix does when it filed findings. The instruction it was given goes into
run.json and one report, as Strix would write it, so the CI job can check
that run.json is not kept and the password is redacted.
"""

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "run"


def die(msg):
    print(f"fake strix: {msg}", file=sys.stderr)
    sys.exit(1)


def reach(network, image, host, port):
    cmd = ["docker", "run", "--rm", "--network", network, "--add-host", "host.docker.internal:host-gateway",
           "--entrypoint", "bash", image, "-c", f"timeout 5 bash -c 'exec 3<>/dev/tcp/{host}/{port}'"]
    return subprocess.run(cmd, capture_output=True, check=False).returncode == 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-n", "--non-interactive", action="store_true")
    ap.add_argument("-t", "--target", action="append", default=[])
    ap.add_argument("-m", "--scan-mode")
    ap.add_argument("--max-budget")
    ap.add_argument("--config")
    ap.add_argument("--instruction-file")
    args = ap.parse_args()

    env = os.environ
    if not args.non_interactive:
        die("not headless (-n)")
    if env.get("STRIX_TELEMETRY") != "false" or env.get("STRIX_NO_UPDATE_CHECK") != "1":
        die("telemetry or the update check is on")
    if not env.get("STRIX_LLM", "").startswith("anthropic/") or not env.get("LLM_API_KEY"):
        die("STRIX_LLM or LLM_API_KEY missing")
    if "LLM_API_BASE" in env:
        die("LLM_API_BASE set without llm-api-base")
    if "@sha256:" not in env.get("STRIX_IMAGE", ""):
        die("STRIX_IMAGE not pinned by digest")
    if not args.config or json.loads(Path(args.config).read_text()) != {"env": {}}:
        die("--config is not a fresh settings file")
    instruction = Path(args.instruction_file).read_text()
    if "ci-user" not in instruction:
        die("the test account is not in the instruction")
    if args.scan_mode != "quick" or args.max_budget is None or len(args.target) != 1:
        die(f"unexpected arguments {sys.argv[1:]}")

    target = urllib.parse.urlsplit(args.target[0])
    network, image = env.get("STRIX_DOCKER_SANDBOX_NETWORK", ""), env["STRIX_IMAGE"]
    if not network:
        die("no STRIX_DOCKER_SANDBOX_NETWORK")
    # A stand-in staging site on the runner, as a localhost target is.
    server = subprocess.Popen([sys.executable, "-I", "-m", "http.server", str(target.port), "--bind", "0.0.0.0"],
                              cwd=tempfile.mkdtemp(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(30):
            try:
                socket.create_connection(("127.0.0.1", target.port), timeout=1).close()
                break
            except OSError:
                time.sleep(1)
        if not reach(network, image, "host.docker.internal", target.port):
            die("the sandbox network cannot reach the target on the runner")
        if reach(network, image, "1.1.1.1", 80):
            die("the sandbox network reaches 1.1.1.1: egress is not limited")
    finally:
        server.terminate()
    print("fake strix: egress allowlist holds (target reachable, 1.1.1.1 dropped)")

    run = Path("strix_runs") / "localhost_0a1b"
    shutil.copytree(FIXTURE, run)
    (run / "run.json").write_text(json.dumps({"status": "completed", "instruction": instruction}))
    with open(run / "vulnerabilities" / "vuln-0003.md", "a") as f:
        f.write(instruction)
    sys.exit(2)


if __name__ == "__main__":
    main()
