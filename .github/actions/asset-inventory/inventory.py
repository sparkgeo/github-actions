#!/usr/bin/env python3
"""Asset inventory from OpenTofu plan JSON or CDK synth templates (issue #115).

Usage: inventory.py --stack tofu|cdk|inventory --input DIR --repo OWNER/NAME --output inventory.json
                    [--required-tags owner,project,environment,data-class,exposure] [--account ID]
                    [--dot FILE] [--svg FILE] [--mermaid FILE] [--mermaid-max-nodes 60]
                    [--diff-base inventory.json] [--report report.md] [--now ISO8601]

tofu: every *.json under --input with planned_values; root_module and nested
child_modules are walked, so module, for_each and count instances appear with
their full address. Tags come from tags_all, tags, effective_labels or labels;
a type that has none of those attributes is recorded as not taggable. A tag
map that is unknown until apply (resource_changes[].change.after_unknown) is
recorded with tags_unknown and no tag_violations; a single unknown value counts
as present. Region comes from the resource's provider configuration (alias and
module included), a constant or a root variable; plan JSON has no source
positions. The stack is the plan file's directory, plus the file name when a
directory holds more than one plan.
cdk: every *.template.json outside cdk.out asset folders; tags from the type's
tag property (Tags, or FileSystemTags, HostedZoneTags, ...), as a Key/Value list
or a map; source path from Metadata["aws:cdk:path"].
inventory: every inventory.json under --input (built by this script in the
callers' plan jobs) merged and re-rendered, with tag_violations re-checked.

A taggable resource gets one tag_violations entry per missing required tag.
Output schema: docs/asset-inventory.schema.json. Exit 0 unless usage error (2):
unreadable inputs and a failed SVG render are warnings. Enforcement is the
tagging gates' job (#114), this is the register.
Standard library only; run with python3 -I.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path


def _contained(path, *roots):
    """Resolve path and refuse it unless it sits under one of roots (default: workspace, runner temp, system temp)."""
    roots = roots or (os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("RUNNER_TEMP") or tempfile.gettempdir(), tempfile.gettempdir())
    p = os.path.realpath(path)
    for r in roots:
        r = os.path.realpath(r)
        if p == r or p.startswith(r + os.sep):
            return p
    raise SystemExit(f"::error::path {path!r} is outside the workspace and runner temp")


TITLE = "asset-inventory"
MARKER = "<!-- asset-inventory -->"
# Mirrors policies/tags/standard.yml; tests/tagging/run.sh fails when it drifts.
DEFAULT_REQUIRED = "owner,project,environment,data-class,exposure"
TOFU_TAG_ATTRS = ("tags_all", "tags", "effective_labels", "labels")
UNKNOWN = "(known after apply)"
# CloudFormation types that take tags, by tag property. Types not listed here
# count as taggable only when they carry Tags; the rest are named in one notice.
CFN_TAG_PROPERTY = {
    "AWS::EFS::FileSystem": "FileSystemTags", "AWS::Route53::HostedZone": "HostedZoneTags",
    "AWS::Cognito::UserPool": "UserPoolTags", "AWS::Backup::BackupVault": "BackupVaultTags",
    "AWS::Backup::BackupPlan": "BackupPlanTags",
}
CFN_TAGGABLE = set(CFN_TAG_PROPERTY) | {
    "AWS::S3::Bucket", "AWS::IAM::Role", "AWS::IAM::User", "AWS::SNS::Topic", "AWS::SQS::Queue",
    "AWS::Lambda::Function", "AWS::DynamoDB::Table", "AWS::EC2::Instance", "AWS::EC2::VPC", "AWS::EC2::Subnet",
    "AWS::EC2::SecurityGroup", "AWS::EC2::Volume", "AWS::EC2::NatGateway", "AWS::EC2::InternetGateway",
    "AWS::EC2::RouteTable", "AWS::EC2::EIP", "AWS::EC2::LaunchTemplate", "AWS::RDS::DBInstance",
    "AWS::RDS::DBCluster", "AWS::ECS::Cluster", "AWS::ECS::Service", "AWS::ECS::TaskDefinition",
    "AWS::EKS::Cluster", "AWS::KMS::Key", "AWS::Logs::LogGroup", "AWS::SecretsManager::Secret",
    "AWS::CloudFront::Distribution", "AWS::ElasticLoadBalancingV2::LoadBalancer",
    "AWS::ElasticLoadBalancingV2::TargetGroup", "AWS::ApiGateway::RestApi", "AWS::ApiGatewayV2::Api",
    "AWS::StepFunctions::StateMachine", "AWS::Events::Rule", "AWS::CloudWatch::Alarm", "AWS::ECR::Repository",
    "AWS::Kinesis::Stream", "AWS::ElastiCache::ReplicationGroup", "AWS::OpenSearchService::Domain",
    "AWS::SSM::Parameter", "AWS::CodeBuild::Project", "AWS::Glue::Job", "AWS::SageMaker::NotebookInstance",
}
CFN_SKIP = {"AWS::CDK::Metadata"}
# Cloud-side name of a resource, when the plan or template states it. Used by
# asset-drift (drift.py) to match register records to live ARNs; null when
# generated at apply time (vpc ids, CDK-generated names). First match wins, so
# a resource's own name comes before a parent's (node_group_name before cluster_name).
TOFU_IDENTIFIER_ATTRS = ("bucket", "function_name", "identifier", "cluster_identifier", "table_name",
                         "repository_name", "domain_name", "node_group_name", "alarm_name", "name", "cluster_name")
CFN_IDENTIFIER_PROPS = ("BucketName", "FunctionName", "RoleName", "TableName", "TopicName", "QueueName", "ClusterName",
                        "RepositoryName", "DBInstanceIdentifier", "DomainName", "LogGroupName", "StreamName",
                        "AlarmName", "StateMachineName", "Name")
# Types whose ARN carries a generated id, not the stated name: no identifier,
# so drift lists them as unmatchable instead of orphaned.
GENERATED_ID_TYPES = {
    "aws_acm_certificate", "aws_cognito_user_pool", "aws_security_group", "aws_api_gateway_rest_api",
    "aws_apigatewayv2_api", "aws_instance", "aws_vpc", "aws_subnet", "aws_route53_zone", "aws_cloudfront_distribution",
    "aws_kms_key", "aws_efs_file_system", "aws_internet_gateway", "aws_nat_gateway", "aws_eip", "aws_route_table",
    "aws_launch_template", "aws_lb_listener",
    "AWS::CertificateManager::Certificate", "AWS::Cognito::UserPool", "AWS::EC2::SecurityGroup", "AWS::ApiGateway::RestApi",
    "AWS::ApiGatewayV2::Api", "AWS::EC2::Instance", "AWS::EC2::VPC", "AWS::EC2::Subnet", "AWS::Route53::HostedZone",
    "AWS::CloudFront::Distribution", "AWS::KMS::Key", "AWS::EFS::FileSystem", "AWS::EC2::InternetGateway",
    "AWS::EC2::NatGateway", "AWS::EC2::EIP", "AWS::EC2::RouteTable", "AWS::EC2::LaunchTemplate",
}
FILL = {"public": "#d9ead3", "internal": "#cfe2f3", "confidential": "#fff2cc", "restricted": "#f4cccc", None: "#eeeeee"}
MAX_ANNOTATIONS = 10   # GitHub shows 10 warnings per step; the rest go into one line
MAX_ROWS = 50          # per report list; the full data is in inventory.json
MAX_REPORT = 60000     # issue comments are capped at 65536 characters
DOT_TIMEOUT = 120


def warn(msg):
    print(f"::warning title={TITLE}::{msg}")


def usage_error(msg):
    print(f"::error title={TITLE}::{msg}")
    return 2


def read_json(path):
    try:
        with open(_contained(path)) as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        warn(f"{path} skipped: {e}")
        return None


def resource_key(r):  # also the DOT node id; asset-register/rollup.py prefixes the repo onto stack to keep repos apart
    return f'{r["stack"]}:{r["id"]}'


def identifier_from(typ, mapping, keys):
    if typ in GENERATED_ID_TYPES:
        return None
    for k in keys:
        v = mapping.get(k)
        if isinstance(v, str) and v:
            return v
    return None


def record(id_, typ, name, stack, account, region, taggable, tags, required, repo, path=None, line=None,
           tags_unknown=False, identifier=None):
    tags = {str(k): str(v) for k, v in (tags or {}).items() if v is not None}
    rec = {
        "id": id_, "type": typ, "name": name, "stack": stack, "account": account, "region": region,
        "identifier": identifier, "taggable": taggable, "tags": tags,
        "tag_violations": [k for k in required if k not in tags] if taggable and not tags_unknown else [],
        "source": {"repo": repo, "path": path, "line": line},
    }
    if tags_unknown:
        rec["tags_unknown"] = True
    return rec


# --- OpenTofu plan JSON ------------------------------------------------------

def tofu_regions(plan):
    """{provider_config_key: region}; region is a constant or a root variable."""
    variables = plan.get("variables") or {}
    out = {}
    for key, cfg in ((plan.get("configuration") or {}).get("provider_config") or {}).items():
        expr = (cfg.get("expressions") or {}).get("region") or {}
        region = expr.get("constant_value")
        refs = expr.get("references") or []
        if region is None and refs and refs[0].startswith("var."):
            region = (variables.get(refs[0][4:]) or {}).get("value")
        out[key] = region if isinstance(region, str) else None
    return out


def tofu_provider_keys(module, prefix=""):
    """{config address (module path without instance keys): provider_config_key}."""
    out = {}
    for r in (module or {}).get("resources", []):
        if r.get("mode") == "managed":
            out[prefix + r["address"]] = r.get("provider_config_key")
    for name, call in ((module or {}).get("module_calls") or {}).items():
        out.update(tofu_provider_keys(call.get("module"), f"{prefix}module.{name}."))
    return out


def tofu_resources(plan, stack, account, required, repo):
    regions = tofu_regions(plan)
    cfg = plan.get("configuration") or {}
    keys = tofu_provider_keys(cfg.get("root_module"))
    unknown = {rc.get("address"): (rc.get("change") or {}).get("after_unknown") or {}
               for rc in plan.get("resource_changes") or [] if isinstance(rc, dict)}

    def region_of(r, module_address):
        conf = re.sub(r"\[[^\]]*\]", "", f"{module_address}.{r['type']}.{r['name']}" if module_address
                      else f"{r['type']}.{r['name']}")
        key = keys.get(conf)
        provider = (r.get("provider_name") or "").rsplit("/", 1)[-1]
        # A module that inherits its provider has a key like "module.x:aws" not in provider_config.
        for k in (key, (key or "").rsplit(":", 1)[-1], provider):
            if k in regions:
                return regions[k]
        return None

    def walk(module):
        for r in module.get("resources", []):
            if r.get("mode") != "managed":
                continue
            values = r.get("values") or {}
            after_unknown = unknown.get(r["address"]) or {}
            tags, tags_unknown = {}, False
            for attr in TOFU_TAG_ATTRS:
                if after_unknown.get(attr) is True:
                    tags_unknown = True  # the whole map is known only after apply
                    continue
                if values.get(attr):
                    tags = dict(values[attr])
                    pending = after_unknown.get(attr)
                    if isinstance(pending, dict):
                        tags.update({k: UNKNOWN for k, v in pending.items() if v is True})
                    break  # an unknown tags_all stays unknown: tags lacks the provider default_tags
            taggable = any(attr in values or attr in after_unknown for attr in TOFU_TAG_ATTRS)
            yield record(r["address"], r["type"], r["name"], stack, account, region_of(r, module.get("address")),
                         taggable, tags, required, repo, tags_unknown=tags_unknown,
                         identifier=identifier_from(r["type"], values, TOFU_IDENTIFIER_ATTRS))
        for child in module.get("child_modules", []):
            yield from walk(child)

    yield from walk((plan.get("planned_values") or {}).get("root_module", {}))


def load_tofu(root, account, required, repo):
    plans = []
    for path in sorted(Path(root).rglob("*.json")):
        plan = read_json(path)
        if isinstance(plan, dict) and "planned_values" in plan:
            plans.append((path, plan))
    per_dir = {}
    for path, _ in plans:
        per_dir[path.parent] = per_dir.get(path.parent, 0) + 1
    for path, plan in plans:
        rel = path.parent.relative_to(root).as_posix()
        if per_dir[path.parent] > 1:  # several plans in one folder: keep their stacks apart
            rel = path.stem if rel == "." else f"{rel}/{path.stem}"
        yield from tofu_resources(plan, rel, account, required, repo)
    if not plans:
        warn(f"no plan JSON with planned_values found under {root}")


# --- CDK / CloudFormation templates -----------------------------------------

def cfn_tags(raw):
    if isinstance(raw, list):
        return {t["Key"]: t["Value"] for t in raw if isinstance(t, dict) and "Key" in t and "Value" in t}
    if isinstance(raw, dict):
        return raw
    return {}


def load_cdk(root, account, required, repo):
    found = 0
    untagged_unknown = set()
    for path in sorted(Path(root).rglob("*.template.json")):
        if any(part.startswith("asset.") for part in path.relative_to(root).parts[:-1]):
            continue  # bundled Lambda and container assets, not stacks
        template = read_json(path)
        resources = template.get("Resources") if isinstance(template, dict) else None
        if not isinstance(resources, dict):
            continue
        found += 1
        stack = path.name[: -len(".template.json")]
        for logical_id, res in resources.items():
            if not isinstance(res, dict):
                continue
            typ = res.get("Type", "")
            if typ in CFN_SKIP:
                continue
            props = res.get("Properties") or {}
            raw = props.get(CFN_TAG_PROPERTY.get(typ, "Tags"))
            taggable = typ in CFN_TAGGABLE or raw is not None
            if not taggable and typ.startswith("AWS::"):
                untagged_unknown.add(typ)
            yield record(logical_id, typ, logical_id, stack, account, None, taggable, cfn_tags(raw), required, repo,
                         path=(res.get("Metadata") or {}).get("aws:cdk:path"),
                         identifier=identifier_from(typ, props, CFN_IDENTIFIER_PROPS))
    if untagged_unknown:
        print(f"::notice title={TITLE}::recorded as not taggable (no Tags and not in the taggable list): "
              f"{', '.join(sorted(untagged_unknown))}")
    if not found:
        warn(f"no plan or template JSON found under {root}")


# --- earlier inventories (merge) ---------------------------------------------

def load_inventory(root, account, required, repo, kinds):
    found = 0
    for path in sorted(Path(root).rglob("inventory.json")):
        inv = read_json(path)
        if not (isinstance(inv, dict) and isinstance(inv.get("resources"), list)):
            continue
        found += 1
        kinds.add(inv.get("stack_kind"))
        for r in inv["resources"]:
            yield record(r["id"], r["type"], r["name"], r["stack"], account or r.get("account"), r.get("region"),
                         r.get("taggable", False), r.get("tags"), required, inv.get("repo") or repo,
                         path=(r.get("source") or {}).get("path"), line=(r.get("source") or {}).get("line"),
                         tags_unknown=r.get("tags_unknown", False),
                         identifier=r["identifier"] if isinstance(r.get("identifier"), str) else None)
    if not found:
        warn(f"no inventory.json found under {root}")


# --- grouping and renderers --------------------------------------------------

def grouped(resources):
    """{project: {environment: {owner: [resource]}}} with "(none)" for missing tags."""
    tree = {}
    for r in resources:
        p = r["tags"].get("project", "(none)")
        e = r["tags"].get("environment", "(none)")
        o = r["tags"].get("owner", "(none)")
        tree.setdefault(p, {}).setdefault(e, {}).setdefault(o, []).append(r)
    return tree


def dot_escape(s):
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def render_dot(resources):
    lines = ["digraph inventory {",
             '  graph [rankdir=LR, fontname="Helvetica", fontsize=11, style="rounded", color="#999999"];',
             '  node [shape=box, style="filled,rounded", fontname="Helvetica", fontsize=10, color="#999999"];']
    n = 0
    for project, envs in sorted(grouped(resources).items()):
        n += 1
        lines.append(f'  subgraph "cluster_{n}" {{ label="project: {dot_escape(project)}";')
        for env, owners in sorted(envs.items()):
            n += 1
            lines.append(f'    subgraph "cluster_{n}" {{ label="environment: {dot_escape(env)}";')
            for owner, items in sorted(owners.items()):
                n += 1
                lines.append(f'      subgraph "cluster_{n}" {{ label="owner: {dot_escape(owner)}";')
                for r in items:
                    attrs = [f'label="{dot_escape(r["type"])}\\n{dot_escape(r["name"])}"',
                             f'fillcolor="{FILL.get(r["tags"].get("data-class"), FILL[None])}"']
                    if r["tag_violations"]:
                        attrs.append('color="red", penwidth=2')
                    lines.append(f'        "{dot_escape(resource_key(r))}" [{", ".join(attrs)}];')
                lines.append("      }")
            lines.append("    }")
        lines.append("  }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def mermaid_label(s):
    # Inside ["..."]: quotes as entities, no line breaks or fences.
    return (s.replace("&", "#amp;").replace('"', "#quot;").replace("<", "#lt;").replace(">", "#gt;")
            .replace("`", "'").replace("\r", " ").replace("\n", " "))


def render_mermaid(resources):
    lines = ["flowchart LR"]
    n = g = 0
    for project, envs in sorted(grouped(resources).items()):
        g += 1
        lines.append(f'  subgraph g{g}["project: {mermaid_label(project)}"]')
        for env, owners in sorted(envs.items()):
            g += 1
            lines.append(f'    subgraph g{g}["environment: {mermaid_label(env)}"]')
            for owner, items in sorted(owners.items()):
                g += 1
                lines.append(f'      subgraph g{g}["owner: {mermaid_label(owner)}"]')
                for r in items:
                    n += 1
                    dc = r["tags"].get("data-class")
                    cls = "violation" if r["tag_violations"] else (dc if dc and dc in FILL else "unclassified")
                    lines.append(f'        n{n}["{mermaid_label(r["type"])}<br/>{mermaid_label(r["name"])}"]:::{cls}')
                lines.append("      end")
            lines.append("    end")
        lines.append("  end")
    for cls, fill in FILL.items():
        lines.append(f"  classDef {cls or 'unclassified'} fill:{fill},stroke:#999999")
    lines.append("  classDef violation fill:#ffffff,stroke:#ff0000,stroke-width:2px")
    return "\n".join(lines) + "\n"


# --- diff and report ---------------------------------------------------------

def diff_against(base, resources):
    """Removed is limited to stacks in this inventory: a PR that plans one stack
    does not report the others as gone."""
    before = {resource_key(r): r for r in base.get("resources", []) if isinstance(r, dict)}
    after = {resource_key(r): r for r in resources}
    stacks = {r["stack"] for r in resources}
    ref = lambda r: {"stack": r["stack"], "id": r["id"]}  # noqa: E731
    added = [ref(after[k]) for k in after if k not in before]
    removed = [ref(before[k]) for k in before if k not in after and before[k]["stack"] in stacks]
    retagged = []
    for k in after:
        if k not in before:
            continue
        b, a = before[k].get("tags") or {}, after[k]["tags"]
        for tag in sorted(set(b) | set(a)):
            if b.get(tag) != a.get(tag):
                retagged.append({**ref(after[k]), "key": tag, "before": b.get(tag), "after": a.get(tag)})
    return {"base_generated_at": base.get("generated_at"), "added": added, "removed": removed, "retagged": retagged}


def cell(v):
    """Plain text for a markdown table cell: one line, no column breaks."""
    return str(v).replace("\r", " ").replace("\n", " ").replace("|", "\\|")


def code(v):
    """Inline code span; backticks become quotes so the span cannot close early."""
    return f"`{cell(v).replace('`', chr(39))}`" if v not in (None, "") else ""


def capped(items, render, what):
    out = [render(i) for i in items[:MAX_ROWS]]
    if len(items) > MAX_ROWS:
        out.append(f"... and {len(items) - MAX_ROWS} more {what}; see `inventory.json` in the `asset-inventory` artefact.")
    return out


def render_report(inv, mermaid, max_nodes):
    res = inv["resources"]
    violations = [r for r in res if r["tag_violations"]]
    lines = [MARKER, f"## Asset inventory: {len(res)} resources, {len(violations)} with missing tags", ""]
    stacks = {}
    for r in res:
        s = stacks.setdefault(r["stack"], [0, 0])
        s[0] += 1
        s[1] += 1 if r["tag_violations"] else 0
    lines += ["| Stack | Resources | Missing tags |", "|---|---|---|"]
    lines += capped(sorted(stacks.items()), lambda sc: f"| {code(sc[0])} | {sc[1][0]} | {sc[1][1]} |", "stacks")
    if violations:
        lines += ["", "### Resources missing required tags", "", "| Resource | Stack | Missing | Owner |", "|---|---|---|---|"]
        lines += capped(violations, lambda r: f'| {code(r["id"])} | {code(r["stack"])} | {cell(", ".join(r["tag_violations"]))} '
                        f'| {code(r["tags"].get("owner"))} |', "resources")
    d = inv.get("diff")
    if d:
        ref = lambda e: code(f'{e["stack"]}:{e["id"]}')  # noqa: E731
        lines += ["", f"### Changes since the published inventory ({d['base_generated_at'] or 'unknown date'})", "",
                  f"Added {len(d['added'])}, removed {len(d['removed'])}, retagged {len(d['retagged'])}."]
        if d["added"]:
            lines += ["", "**Added:**", ""] + capped(d["added"], lambda e: f"- {ref(e)}", "added")
        if d["removed"]:
            lines += ["", "**Removed:**", ""] + capped(d["removed"], lambda e: f"- {ref(e)}", "removed")
        if d["retagged"]:
            lines += ["", "| Resource | Tag | Before | After |", "|---|---|---|---|"]
            lines += capped(d["retagged"], lambda t: f"| {ref(t)} | {code(t['key'])} | {code(t['before'])} | "
                            + (f"**{code(t['after'])}**" if t["key"] == "owner" and t["after"] else code(t["after"])) + " |",
                            "tag changes")
    lines += ["", "### Diagram", ""]
    if len(res) <= max_nodes:
        lines += ["```mermaid", mermaid.rstrip("\n"), "```"]
    else:
        lines.append(f"{len(res)} resources exceed the Mermaid limit of {max_nodes}; see `inventory.svg` in the `asset-inventory` artefact.")
    report = "\n".join(lines) + "\n"
    if len(report) > MAX_REPORT:
        cut = report.rfind("\n", 0, MAX_REPORT - 200)
        report = report[:cut] + "\n\nReport truncated to fit a PR comment; see `report.md` in the `asset-inventory` artefact.\n"
    return report


def render_svg(dot, path):
    if not shutil.which("dot"):
        warn("graphviz dot not installed; SVG not rendered")
        return
    try:
        subprocess.run(["dot", "-Tsvg", "-o", path], input=dot, text=True, check=True,
                       capture_output=True, timeout=DOT_TIMEOUT)
    except subprocess.TimeoutExpired:
        warn(f"dot took longer than {DOT_TIMEOUT}s; SVG not rendered")
    except (subprocess.CalledProcessError, OSError) as e:
        warn(f"dot failed; SVG not rendered: {(getattr(e, 'stderr', '') or str(e)).strip()[:500]}")
    else:
        return
    Path(path).unlink(missing_ok=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stack", required=True)
    ap.add_argument("--input", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--required-tags", default=DEFAULT_REQUIRED)
    ap.add_argument("--account", default=None)
    ap.add_argument("--dot")
    ap.add_argument("--svg")
    ap.add_argument("--mermaid")
    ap.add_argument("--mermaid-max-nodes", type=int, default=60)
    ap.add_argument("--diff-base")
    ap.add_argument("--report")
    ap.add_argument("--now")
    args = ap.parse_args()

    if args.stack not in ("tofu", "cdk", "inventory"):
        return usage_error(f"stack must be tofu, cdk or inventory, got '{args.stack}'")
    if not Path(args.input).is_dir():
        return usage_error(f"input directory {args.input} does not exist")
    required = [t.strip() for t in (args.required_tags or DEFAULT_REQUIRED).split(",") if t.strip()]
    now = args.now or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    kinds = set()
    if args.stack == "inventory":
        loaded = list(load_inventory(args.input, args.account, required, args.repo, kinds))
    else:
        kinds.add(args.stack)
        loaded = list((load_tofu if args.stack == "tofu" else load_cdk)(args.input, args.account, required, args.repo))
    kinds.discard(None)
    resources, seen = [], set()
    for r in sorted(loaded, key=lambda r: (r["stack"], r["id"])):
        if resource_key(r) in seen:
            warn(f"duplicate resource {resource_key(r)} dropped; give each plan its own stack directory")
            continue
        seen.add(resource_key(r))
        resources.append(r)
    violations = [r for r in resources if r["tag_violations"]]
    inv = {
        "generated_at": now, "repo": args.repo,
        "stack_kind": kinds.pop() if len(kinds) == 1 else "mixed",
        "required_tags": required,
        "counts": {"resources": len(resources), "taggable": sum(1 for r in resources if r["taggable"]),
                   "violations": len(violations)},
        "resources": resources,
    }
    if args.diff_base:
        base = read_json(args.diff_base)
        if isinstance(base, dict):
            inv["diff"] = diff_against(base, resources)

    for r in violations[:MAX_ANNOTATIONS]:
        warn(f'{r["stack"]} {r["id"]} is missing {", ".join(r["tag_violations"])}')
    if len(violations) > MAX_ANNOTATIONS:
        warn(f"... and {len(violations) - MAX_ANNOTATIONS} more resources with missing tags; see the report")

    with open(args.output, "w") as f:
        json.dump(inv, f, indent=1)
        f.write("\n")
    dot = render_dot(resources)
    mermaid = render_mermaid(resources)
    if args.dot:
        with open(args.dot, "w") as f:
            f.write(dot)
    if args.mermaid:
        with open(args.mermaid, "w") as f:
            f.write(mermaid)
    if args.svg:
        render_svg(dot, args.svg)
    report = render_report(inv, mermaid, args.mermaid_max_nodes)
    if args.report:
        with open(args.report, "w") as f:
            f.write(report)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write(report)
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write(f"resource-count={len(resources)}\nviolation-count={len(violations)}\n"
                    f"added-count={len(inv.get('diff', {}).get('added', []))}\nreport-path={args.report or ''}\n")
    print(f"{TITLE}: {len(resources)} resources, {len(violations)} with missing tags")
    return 0


if __name__ == "__main__":
    sys.exit(main())
