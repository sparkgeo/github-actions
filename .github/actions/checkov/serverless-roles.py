#!/usr/bin/env python3
"""Flag IAM roles shared by more than one function in CloudFormation, SAM or
CDK templates (issue #183, plan Step 17 Standard: one least-privilege role
per function).

Usage: serverless-roles.py --template FILE_OR_DIR [--template ...] [--fail]

Reads every *.json, *.yaml and *.yml under the given paths that has a
top-level "Resources" map, collects AWS::Lambda::Function and
AWS::Serverless::Function resources and the role each references (Ref,
Fn::GetAtt, Fn::Sub or a literal ARN; a SAM function without Role takes
Globals.Function.Role), and reports any role used by two or more functions
as one error annotation per role. YAML needs PyYAML (present on GitHub's
Ubuntu runners); without it YAML templates are skipped with a notice. A
missing path is an error. With --fail, exit 1 when a role is shared or when
no function is found. Standard library otherwise; run with python3 -I.
"""

import argparse
import json
import os
import sys
import tempfile

FUNCTION_TYPES = {"AWS::Lambda::Function", "AWS::Serverless::Function"}

try:
    import yaml

    class _CfnLoader(yaml.SafeLoader):
        """SafeLoader that reads CloudFormation short-form tags (!Ref, !GetAtt,
        !Sub, ...) as their long-form {"Ref": ...} / {"Fn::...": ...} maps."""

    def _cfn_tag(loader, suffix, node):
        key = "Ref" if suffix == "Ref" else f"Fn::{suffix}"
        if isinstance(node, yaml.ScalarNode):
            value = loader.construct_scalar(node)
            if suffix == "GetAtt":
                value = value.split(".", 1)
        elif isinstance(node, yaml.SequenceNode):
            value = loader.construct_sequence(node, deep=True)
        else:
            value = loader.construct_mapping(node, deep=True)
        return {key: value}

    _CfnLoader.add_multi_constructor("!", _cfn_tag)
except ImportError:  # shortcut: YAML is skipped without PyYAML; vendor a parser if a runner lacks it
    yaml = None


def esc(value):
    """Escape a value for a workflow command: template names come from the PR."""
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def esc_prop(value):
    """Escape a workflow command property value (file=...): also ':' and ','."""
    return esc(value).replace(":", "%3A").replace(",", "%2C")


def role_key(value):
    """One key per role, whichever way the template writes the reference."""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        if "Ref" in value:
            return str(value["Ref"])
        if "Fn::GetAtt" in value:
            att = value["Fn::GetAtt"]
            if isinstance(att, list) and att:
                return str(att[0])
            return str(att).split(".", 1)[0]  # "Role.Arn" names the same role as ["Role", "Arn"]
        if "Fn::Sub" in value:
            return f'Sub({value["Fn::Sub"]})'
    return json.dumps(value, sort_keys=True)


def templates(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, _, files in os.walk(p):
                for f in sorted(files):
                    yield os.path.join(root, f)
        else:
            yield p


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


def load(path):
    # A template (or a symlink in the scanned tree) must not point outside the workspace.
    with open(_contained(path)) as f:
        if path.endswith(".json"):
            return json.load(f)
        return yaml.load(f, Loader=_CfnLoader)  # noqa: S506 - SafeLoader subclass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--template", action="append", required=True)
    ap.add_argument("--fail", action="store_true")
    args = ap.parse_args()

    missing = [p for p in args.template if not os.path.exists(p)]
    for p in missing:
        print(f"::error title=serverless-roles::template path {esc(p)} does not exist")
    if missing:
        return 2

    shared_total, functions_seen, skipped = 0, 0, []
    for path in templates(args.template):
        is_yaml = path.endswith((".yaml", ".yml"))
        if not (is_yaml or path.endswith(".json")):
            continue
        if is_yaml and yaml is None:
            skipped.append(path)
            continue
        try:
            doc = load(path)
        except (OSError, ValueError, UnicodeDecodeError) as e:
            print(f"::notice file={esc_prop(path)},title=serverless-roles::not read ({esc(type(e).__name__)})")
            continue
        except Exception as e:  # yaml.YAMLError and friends
            print(f"::notice file={esc_prop(path)},title=serverless-roles::not read ({esc(type(e).__name__)})")
            continue
        resources = doc.get("Resources") if isinstance(doc, dict) else None
        if not isinstance(resources, dict):
            continue
        globals_fn = (doc.get("Globals") or {}).get("Function") or {}
        global_role = globals_fn.get("Role") if isinstance(globals_fn, dict) else None
        by_role = {}
        for logical_id, res in resources.items():
            if not isinstance(res, dict) or res.get("Type") not in FUNCTION_TYPES:
                continue
            functions_seen += 1
            role = (res.get("Properties") or {}).get("Role")
            if role is None and res["Type"] == "AWS::Serverless::Function":
                role = global_role  # SAM applies Globals.Function.Role; none means SAM makes one per function
            if role is None:
                if res["Type"] == "AWS::Lambda::Function":
                    print(f"::warning file={esc_prop(path)},title=serverless-roles::{esc(logical_id)} declares no Role; CloudFormation will not deploy it")
                continue
            by_role.setdefault(role_key(role), []).append(logical_id)
        for role, fns in sorted(by_role.items()):
            if len(fns) > 1:
                shared_total += 1
                print(f'::error file={esc_prop(path)},title=serverless-roles SPK_SLS_1::role {esc(role)} is shared by {len(fns)} functions ({esc(", ".join(fns))}); give each function its own least-privilege role')
    for path in skipped:
        print(f"::notice file={esc_prop(path)},title=serverless-roles::YAML template skipped: PyYAML is not installed")
    if functions_seen == 0:
        print(f"::{'error' if args.fail else 'warning'} title=serverless-roles::no Lambda function found under {esc(', '.join(args.template))}; check template-path")
    print(f"serverless-roles: {functions_seen} functions, {shared_total} shared role(s), {len(skipped)} YAML template(s) skipped")
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as f:
            f.write(f"shared-roles={shared_total}\nfunctions={functions_seen}\n")
    return 1 if (args.fail and (shared_total or functions_seen == 0)) else 0


if __name__ == "__main__":
    sys.exit(main())
