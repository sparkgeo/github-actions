#!/usr/bin/env python3
"""SPK_AI_1: Bedrock model invocation logging is declared wherever Bedrock
resources are (issue #189, plan Step 17 Standard: "invocation logging on").

Usage: ai-logging.py --directory DIR [--skip-checks IDS] [--fail]

Scans *.tf and *.tf.json under the directory. When any file declares a
Bedrock agent, custom model, inference profile or provisioned throughput and
no file declares aws_bedrock_model_invocation_logging_configuration, emits one
error per Bedrock resource (a warning without --fail). The check is
repo-wide, not per root module: invocation logging is one setting per
account and region, and teams often declare it in a separate
account-baseline root. CloudFormation templates get a notice: the setting
has no CloudFormation resource, so verify it in the account. A checkov graph policy cannot express "resource B exists when
resource A exists", hence this script.

Suppression, as for checkov checks: SPK_AI_1 in --skip-checks (the workflow's
skip-checks input) turns the check off; a "checkov:skip=SPK_AI_1" comment
inside a resource block exempts that resource. The composite checkout
(.sparkgeo-github-actions) is never scanned. Unreadable files get a warning.
Exit 1 with --fail when an error fires. Standard library only; run with
python3 -I.
"""

import argparse
import json
import os
import re
import sys

CHECK_ID = "SPK_AI_1"
BEDROCK_TYPES = (
    "aws_bedrockagent_agent",
    "aws_bedrock_custom_model",
    "aws_bedrock_inference_profile",
    "aws_bedrock_provisioned_model_throughput",
)
LOGGING_TYPE = "aws_bedrock_model_invocation_logging_configuration"
RESOURCE_RE = re.compile(r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"', re.M)
# shortcut: a block ends at the next top-level "}" (terraform fmt layout); parse HCL if that misfires
BLOCK_END_RE = re.compile(r"^}", re.M)
SKIP_RE = re.compile(r"checkov:skip=" + CHECK_ID + r"\b")
CFN_BEDROCK_RE = re.compile(r"""["']?Type["']?\s*:\s*["']?AWS::Bedrock::""")
SKIP_DIRS = {".terraform", ".git", "node_modules", ".sparkgeo-github-actions"}
CFN_MAX_BYTES = 5 * 1024 * 1024  # larger .json/.yaml files are data, not templates


def esc(value):
    """Escape a value for a workflow command: paths and names come from the PR."""
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def esc_prop(value):
    """Escape a workflow command property value (file=...): also ':' and ','."""
    return esc(value).replace(":", "%3A").replace(",", "%2C")


def tf_resources(text):
    """(type, name, skipped) for every resource block in HCL text."""
    out = []
    for m in RESOURCE_RE.finditer(text):
        end = BLOCK_END_RE.search(text, m.end())
        block = text[m.start():end.end() if end else len(text)]
        out.append((m.group(1), m.group(2), bool(SKIP_RE.search(block))))
    return out


def tf_json_resources(doc):
    """(type, name, skipped) for every resource in a .tf.json document. The
    "resource" key may be an object or a list of objects."""
    blocks = doc.get("resource") if isinstance(doc, dict) else None
    if isinstance(blocks, dict):
        blocks = [blocks]
    out = []
    for block in blocks if isinstance(blocks, list) else []:
        for typ, items in (block.items() if isinstance(block, dict) else []):
            for item in items if isinstance(items, list) else [items]:
                for name in (item if isinstance(item, dict) else {}):
                    out.append((typ, name, False))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--directory", required=True)
    ap.add_argument("--skip-checks", default="")
    ap.add_argument("--fail", action="store_true")
    args = ap.parse_args()

    if CHECK_ID in {s.strip() for s in args.skip_checks.split(",")}:
        print(f"ai-logging: {CHECK_ID} skipped (skip-checks)")
        return 0
    if not os.path.isdir(args.directory):
        print(f"::error title=checkov {CHECK_ID}::directory {esc(args.directory)} does not exist")
        return 2

    bedrock, exempt, logging_seen, cfn_notices = [], 0, False, []
    for root, dirs, files in os.walk(args.directory):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            path = os.path.normpath(os.path.join(root, name))  # no leading ./ in annotation paths
            is_tf, is_tf_json = name.endswith(".tf"), name.endswith(".tf.json")
            if not (is_tf or is_tf_json or name.endswith((".json", ".yaml", ".yml", ".template"))):
                continue
            try:
                if not (is_tf or is_tf_json) and os.path.getsize(path) > CFN_MAX_BYTES:
                    continue
                with open(path, encoding="utf-8", errors="replace") as f:
                    text = f.read()
                res = tf_resources(text) if is_tf else tf_json_resources(json.loads(text)) if is_tf_json else None
            except (OSError, ValueError) as e:
                print(f"::warning file={esc_prop(path)},title=checkov {CHECK_ID}::not read ({esc(type(e).__name__)}); its resources are not checked")
                continue
            if res is None:
                if CFN_BEDROCK_RE.search(text):
                    cfn_notices.append(path)
                continue
            for typ, rname, skipped in res:
                if typ == LOGGING_TYPE:
                    logging_seen = True
                elif typ in BEDROCK_TYPES:
                    if skipped:
                        exempt += 1
                    else:
                        bedrock.append((path, f"{typ}.{rname}"))

    failed = bool(bedrock) and not logging_seen
    if failed:
        level = "error" if args.fail else "warning"  # same split as gate.sh: error only when it blocks
        for path, addr in bedrock:
            print(f"::{level} file={esc_prop(path)},title=checkov {CHECK_ID}::{esc(addr)} is declared but no {LOGGING_TYPE} is; turn on model invocation logging to CloudWatch or S3 in this repository, or skip {CHECK_ID} where another configuration owns it")
    for path in cfn_notices:
        print(f"::notice file={esc_prop(path)},title=checkov {CHECK_ID}::Bedrock resources in a CloudFormation template: invocation logging is an account setting with no CloudFormation resource; verify it in the account (aws bedrock get-model-invocation-logging-configuration)")
    print(f"ai-logging: {len(bedrock)} Bedrock resource(s), {exempt} skipped inline, invocation logging {'declared' if logging_seen else 'not declared'}, {len(cfn_notices)} CloudFormation template(s) noted")
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as f:
            f.write(f"bedrock-resources={len(bedrock)}\ninvocation-logging={'true' if logging_seen else 'false'}\n")
    return 1 if (failed and args.fail) else 0


if __name__ == "__main__":
    sys.exit(main())
