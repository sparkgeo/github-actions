#!/usr/bin/env python3
"""Retention and residency enforcement in IaC (issue #120, plan Step 36).

Usage: check.py --retention retention.yml (--plan-json plan.json | --template template.json [--manifest manifest.json])
                [--region REGION] [--fail-on none|mismatch|all] [--comment comment.md] [--name NAME] [--output report.json]

Runs in a virtualenv with PyYAML. Compares retention.yml (one entry per data
store: retention, mechanism, optional residency and ttl_attribute) with an
OpenTofu plan JSON or a CloudFormation template (CDK synth output):

  SPK_RET_1  every store in retention.yml exists in the plan, and every
             resource tagged data-class confidential or restricted of a
             retention-bearing type has an entry
  SPK_RET_2  S3 bucket with mechanism lifecycle: the enabled rules that cover
             the whole bucket expire current objects at the declared days;
             with versioning on, noncurrent versions too
  SPK_RET_3  CloudWatch log group: retention_in_days is the CloudWatch value
             for the declared period (0 or absent never expires)
  SPK_RET_4  RDS: backup_retention_period equals the declared value
  SPK_RET_5  DynamoDB with mechanism ttl: TTL enabled, on ttl_attribute when
             declared
  SPK_RET_6  AWS Backup plan rules and their copies expire no later than the
             longest declared retention plus defaults.backup_expiry_grace
  SPK_RES_1  resources tagged confidential or restricted sit in
             defaults.allowed_regions (or the store's residency); S3
             replication destinations and backup copy destinations too

fail-on: none (report), mismatch (mismatches and missing entries fail, the
default), all (residency and orphan findings fail too). The PR comment and
summary list every store: declared, implemented, status.
"""

import argparse
import json
import os
import re
import sys

import yaml

TYPES = {  # IaC type -> (mechanism, kind)
    "aws_s3_bucket": ("lifecycle", "s3"), "AWS::S3::Bucket": ("lifecycle", "s3"),
    "aws_cloudwatch_log_group": ("retention_in_days", "logs"), "AWS::Logs::LogGroup": ("retention_in_days", "logs"),
    "aws_rds_cluster": ("backup_retention", "rds"), "aws_db_instance": ("backup_retention", "rds"),
    "AWS::RDS::DBCluster": ("backup_retention", "rds"), "AWS::RDS::DBInstance": ("backup_retention", "rds"),
    "aws_dynamodb_table": ("ttl", "dynamodb"), "AWS::DynamoDB::Table": ("ttl", "dynamodb"),
}
SENSITIVE = {"confidential", "restricted"}
MECHANISMS = {m for m, _ in TYPES.values()}
# CloudWatch Logs accepts only these retention_in_days values; a declared
# period maps to the smallest one at or above it (1y -> 365, 7y -> 2557).
LOG_DAYS = (1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653)
TOP_KEYS = {"version", "defaults", "stores"}
DEFAULT_KEYS = {"allowed_regions", "backup_expiry_grace"}


def days(text):
    """90d -> 90, 12m -> 360, 7y -> 2555; until-<event> -> None (not comparable)."""
    m = re.fullmatch(r"(\d+)([dmy])", str(text).strip())
    if not m:
        return None
    return int(m.group(1)) * {"d": 1, "m": 30, "y": 365}[m.group(2)]


def tags_of(values):
    t = values.get("tags_all") or values.get("tags") or values.get("Tags") or {}
    if isinstance(t, list):  # CloudFormation [{Key, Value}]
        t = {x.get("Key"): x.get("Value") for x in t if isinstance(x, dict)}
    return {str(k).lower(): str(v).lower() for k, v in t.items()}


def all_refs(v):
    """Every reference under an expression, at any depth (nested blocks are lists of dicts)."""
    out, stack = [], [v]
    while stack:
        x = stack.pop()
        if isinstance(x, dict):
            out.extend(r for r in x.get("references", []) if isinstance(r, str))
            stack.extend(y for k, y in x.items() if k != "references")
        elif isinstance(x, list):
            stack.extend(x)
    return out


class Model:
    """Resources as {address: {type, values, region, refs}} from either input.

    aliases maps another name of a resource (the CDK aws:cdk:path) to its key,
    so every resource is visited once."""

    def __init__(self):
        self.resources = {}
        self.aliases = {}

    def key(self, name):
        return name if name in self.resources else self.aliases.get(name)

    def get(self, name):
        k = self.key(name)
        return self.resources.get(k) if k else None

    @classmethod
    def from_plan(cls, plan, default_region):
        m = cls()
        cfg = plan.get("configuration") or {}
        variables = plan.get("variables") or {}
        providers = {}  # provider config key ("aws", "aws.west", "module.x:aws") -> region or None
        for key, p in (cfg.get("provider_config") or {}).items():
            expr = (p.get("expressions") or {}).get("region") or {}
            region = expr.get("constant_value")
            refs = expr.get("references") or []
            if region is None and refs and refs[0].startswith("var."):  # a root variable: its planned value
                region = (variables.get(refs[0][4:]) or {}).get("value")
            providers[key] = region if isinstance(region, str) else None
        meta = {}  # config address (module prefix, no index) -> (region, refs)

        def region_of(key, prefix, passed):
            # A module resource names its module-local provider; follow the
            # module call's providers map up to the root, else the parent's config.
            if key in passed:
                return passed[key]
            # OpenTofu writes a passed-in provider as the root key (aws.east) and an
            # inherited one as "module.x:aws", which is the root's aws.
            for k in (f"{prefix.rstrip('.')}:{key}" if prefix else key, key, key.rsplit(":", 1)[-1]):
                if k in providers:
                    return providers[k] or default_region or None
            return default_region or None

        def walk_cfg(mod, prefix="", passed=None):
            passed = passed or {}
            for r in mod.get("resources", []):
                if r.get("mode", "managed") != "managed":
                    continue
                refs = {k: [prefix + x for x in all_refs(v)] for k, v in (r.get("expressions") or {}).items()}
                meta[prefix + r["address"]] = (region_of(r.get("provider_config_key") or "aws", prefix, passed), refs)
            for name, call in (mod.get("module_calls") or {}).items():
                child = {}
                for local, parent in (call.get("providers") or {}).items():  # not in every format; best effort
                    child[local] = region_of(parent, prefix, passed)
                walk_cfg(call.get("module") or {}, f"{prefix}module.{name}.", child or passed)

        walk_cfg(cfg.get("root_module") or {})

        def walk(mod):
            for r in mod.get("resources", []):
                if r.get("mode", "managed") != "managed":
                    continue
                base = re.sub(r"\[[^\]]*\]", "", r["address"])
                region, refs = meta.get(base, (default_region or None, {}))
                m.resources[r["address"]] = {"type": r["type"], "values": r.get("values") or {}, "region": region, "refs": refs}
            for child in mod.get("child_modules", []):
                walk(child)

        walk((plan.get("planned_values") or {}).get("root_module") or {})
        for rc in plan.get("resource_changes", []):
            if rc.get("change", {}).get("actions") == ["delete"]:
                m.resources.pop(rc["address"], None)
        return m

    @classmethod
    def from_template(cls, template, region):
        m = cls()
        for lid, r in (template.get("Resources") or {}).items():
            props = r.get("Properties") or {}
            refs = {}
            for k, v in props.items():
                found = []
                stack = [v]
                while stack:
                    x = stack.pop()
                    if isinstance(x, dict):
                        if "Ref" in x and isinstance(x["Ref"], str):
                            found.append(x["Ref"])
                        if "Fn::GetAtt" in x and isinstance(x["Fn::GetAtt"], list):
                            found.append(x["Fn::GetAtt"][0])
                        stack.extend(x.values())
                    elif isinstance(x, list):
                        stack.extend(x)
                if found:
                    refs[k] = found
            m.resources[lid] = {"type": r.get("Type", ""), "values": props, "region": region, "refs": refs}
            path = (r.get("Metadata") or {}).get("aws:cdk:path")
            if path:
                m.aliases[path] = lid
        return m

    def referencing(self, type_, field, target):
        """Resources of type_ whose field references target (by address or by name value)."""
        out = []
        tvals = self.resources.get(target, {}).get("values", {})
        names = {v for v in (tvals.get("bucket"), tvals.get("BucketName"), tvals.get("id")) if v}
        base = re.sub(r"\[[^\]]*\]$", "", target)
        for r in self.resources.values():
            if r["type"] != type_:
                continue
            value = r["values"].get(field)
            if names and isinstance(value, str):  # known at plan time: exact, also for count/for_each instances
                if value in names:
                    out.append(r)
            elif any(x == target or x == base or x.startswith(base + ".") for x in r["refs"].get(field, [])):
                out.append(r)  # unknown until apply: the configuration reference decides
        return out


def first(seq):
    return seq[0] if isinstance(seq, list) and seq else (seq if isinstance(seq, dict) else {})


def whole_bucket(rule):
    """True when a lifecycle rule applies to every object (no prefix, tag or size filter)."""
    if rule.get("Prefix") or rule.get("TagFilters") or rule.get("ObjectSizeGreaterThan") or rule.get("ObjectSizeLessThan"):
        return False
    if rule.get("prefix"):
        return False
    for f in rule.get("filter") or []:
        if not isinstance(f, dict):
            return False
        if f.get("prefix") or f.get("tag") or f.get("and") or f.get("object_size_greater_than") or f.get("object_size_less_than"):
            return False
    return True


def soonest(values):
    """The earliest expiry among rules that set one; None when none does."""
    got = [int(x) for x in values if x is not None]
    return min(got) if got else None


def check_store(model, key, spec, findings):
    r = model.get(key)
    if r is None:
        findings.append(("SPK_RET_1", "missing", key, "declared in retention.yml but not in the plan", spec.get("retention"), "absent"))
        return None
    want = days(spec.get("retention"))
    mech = spec.get("mechanism") or TYPES.get(r["type"], ("", ""))[0]
    kind = TYPES.get(r["type"], ("", ""))[1]
    v = r["values"]
    got = None
    if kind == "s3" and mech == "lifecycle":
        # Only rules that cover the whole bucket count: a prefix, tag or size
        # filter leaves other objects unexpired.
        if r["type"].startswith("AWS::"):
            rules = [x for x in (v.get("LifecycleConfiguration") or {}).get("Rules", []) if x.get("Status", "Enabled") == "Enabled" and whole_bucket(x)]
            exp = soonest(x.get("ExpirationInDays") for x in rules)
            nonc = soonest((x.get("NoncurrentVersionExpiration") or {}).get("NoncurrentDays") for x in rules)
            versioned = (v.get("VersioningConfiguration") or {}).get("Status") == "Enabled"
        else:
            rules = [x for lc in model.referencing("aws_s3_bucket_lifecycle_configuration", "bucket", model.key(key))
                     for x in lc["values"].get("rule", []) if x.get("status", "Enabled") == "Enabled" and whole_bucket(x)]
            exp = soonest(first(x.get("expiration")).get("days") for x in rules)
            nonc = soonest(first(x.get("noncurrent_version_expiration")).get("noncurrent_days") for x in rules)
            versioned = any(first(x["values"].get("versioning_configuration")).get("status") == "Enabled"
                            for x in model.referencing("aws_s3_bucket_versioning", "bucket", model.key(key)))
        got = f"{exp}d" if exp is not None else "never"
        if exp is None:
            findings.append(("SPK_RET_2", "mismatch", key, "no enabled lifecycle rule that covers the whole bucket expires objects", spec.get("retention"), "none"))
        elif want is not None and int(exp) != want:
            findings.append(("SPK_RET_2", "mismatch", key, f"lifecycle expiration {exp} days, declared {want}", spec.get("retention"), f"{exp}d"))
        elif versioned and (nonc is None or (want is not None and int(nonc) != want)):
            findings.append(("SPK_RET_2", "mismatch", key, f"versioning is on but noncurrent versions expire after {nonc if nonc is not None else 'never'}, declared {want}", spec.get("retention"), f"{exp}d current, {nonc or 'never'} noncurrent"))
    elif kind == "logs":
        got = v.get("retention_in_days", v.get("RetentionInDays"))
        if not got:
            findings.append(("SPK_RET_3", "mismatch", key, "retention_in_days is 0 or absent (never expires)", spec.get("retention"), "never"))
        elif want is not None and int(got) != next((d for d in LOG_DAYS if d >= want), want):
            findings.append(("SPK_RET_3", "mismatch", key, f"retention_in_days {got}, declared {spec.get('retention')} ({next((d for d in LOG_DAYS if d >= want), want)})", spec.get("retention"), f"{got}d"))
        got = f"{got}d" if got else "never"
    elif kind == "rds":
        got = v.get("backup_retention_period", v.get("BackupRetentionPeriod"))
        if got is None:
            findings.append(("SPK_RET_4", "mismatch", key, "backup_retention_period not set", spec.get("retention"), "default"))
        elif want is not None and int(got) != want:
            findings.append(("SPK_RET_4", "mismatch", key, f"backup_retention_period {got}, declared {want}", spec.get("retention"), f"{got}d"))
        got = f"{got}d" if got is not None else "default"
    elif kind == "dynamodb" and mech == "ttl":
        ttl = first(v.get("ttl")) if not r["type"].startswith("AWS::") else (v.get("TimeToLiveSpecification") or {})
        enabled = ttl.get("enabled", ttl.get("Enabled"))
        attr = ttl.get("attribute_name", ttl.get("AttributeName"))
        got = f"ttl on {attr}" if enabled else "ttl off"
        if not enabled:
            findings.append(("SPK_RET_5", "mismatch", key, "TTL is not enabled", spec.get("retention"), got))
        elif spec.get("ttl_attribute") and attr != spec["ttl_attribute"]:
            findings.append(("SPK_RET_5", "mismatch", key, f"TTL attribute {attr}, declared {spec['ttl_attribute']}", spec.get("retention"), got))
    elif mech not in MECHANISMS:  # a typo must not turn the check into a warning
        findings.append(("SPK_RET_1", "mismatch", key, f"unknown mechanism {mech!r}; one of {', '.join(sorted(MECHANISMS))}", spec.get("retention"), "unchecked"))
    else:
        findings.append(("SPK_RET_1", "orphan", key, f"mechanism {mech!r} is not checkable for {r['type']}", spec.get("retention"), "unchecked"))
    return got  # check_store adds at most one finding: main() reads the row status from it


def buckets_in(model, refs, source, types=("aws_s3_bucket", "AWS::S3::Bucket")):
    """Distinct resources of the given types that refs point at, other than source."""
    out, seen = [], set()
    for x in refs:
        for cand in (x, x.rsplit(".", 1)[0]):
            k = model.key(cand)
            if k and k != source and k not in seen and model.resources[k]["type"] in types:
                seen.add(k)
                out.append(model.resources[k])
    return out


def arn_region(arn):
    parts = str(arn).split(":")
    return parts[3] if len(parts) > 4 and parts[0] == "arn" else None


def check_unlisted(model, by_key, source, findings, rows):
    """SPK_RET_1: sensitive retention-bearing resources without an entry."""
    for addr, r in model.resources.items():
        if r["type"] in TYPES and tags_of(r["values"]).get("data-class") in SENSITIVE and addr not in by_key:
            findings.append(("SPK_RET_1", "missing", addr, f"tagged data-class {tags_of(r['values'])['data-class']} but has no entry in {source}", "-", "-"))
            rows.append((addr, "-", "-", "-", "missing"))


def check_residency(model, by_key, allowed, findings):
    """SPK_RES_1: tagged sensitive resources, and any store with a declared residency,
    sit in the allowed regions; so do their S3 replication destinations."""
    for addr, r in model.resources.items():
        declared = by_key.get(addr, {}).get("residency")
        if tags_of(r["values"]).get("data-class") not in SENSITIVE and not declared:
            continue
        allowed_here = {str(x) for x in (declared or allowed)}
        if allowed_here and r["region"] and r["region"] not in allowed_here:
            findings.append(("SPK_RES_1", "residency", addr, f"created in {r['region']}, allowed {', '.join(sorted(allowed_here))}", "-", r["region"]))
        elif allowed_here and not r["region"]:
            findings.append(("SPK_RES_1", "orphan", addr, "region unknown (no provider region or manifest environment; pass --region)", "-", "?"))
        # Replication destinations: S3 ARNs carry no region, so the destination
        # must be a bucket in the same plan or template to be checked.
        dests = []
        if r["type"] == "aws_s3_bucket":
            for rc in model.referencing("aws_s3_bucket_replication_configuration", "bucket", addr):
                dests.append(buckets_in(model, rc["refs"].get("rule", []), addr))
        elif r["type"] == "AWS::S3::Bucket" and r["values"].get("ReplicationConfiguration"):
            dests.append(buckets_in(model, r["refs"].get("ReplicationConfiguration", []), addr))
        for found in dests:
            if not found:
                findings.append(("SPK_RES_1", "orphan", addr, "replicated to a bucket outside this plan; destination region not checked", "-", "?"))
            for t in found:
                if t["region"] and allowed_here and t["region"] not in allowed_here:
                    findings.append(("SPK_RES_1", "residency", addr, f"replicated to {t['region']}, allowed {', '.join(sorted(allowed_here))}", "-", t["region"]))


def check_backups(model, stores, allowed, grace, findings):
    """SPK_RET_6: backup and copy expiry within the longest declared retention plus
    grace; SPK_RES_1 for copy destinations. An until-<event> store (legal hold)
    has no upper bound, so then only "never expires" is checked."""
    open_ended = sorted(k for k, sp in stores.items() if (sp or {}).get("retention") and days((sp or {}).get("retention")) is None)
    longest = max([d for d in (days((sp or {}).get("retention")) for sp in stores.values()) if d is not None] or [0])
    bound = None if open_ended else longest + grace
    for addr, r in model.resources.items():
        if r["type"] not in ("aws_backup_plan", "AWS::Backup::BackupPlan"):
            continue
        tf = r["type"] == "aws_backup_plan"
        rules = r["values"].get("rule", []) if tf else (r["values"].get("BackupPlan") or {}).get("BackupPlanRule", [])
        if open_ended and rules:
            findings.append(("SPK_RET_6", "orphan", addr, f"upper bound not checked: {', '.join(open_ended)} has an until-<event> retention", "-", "-"))
        for rule in rules:
            name = rule.get("rule_name", rule.get("RuleName", "?"))
            copies = rule.get("copy_action", []) if tf else rule.get("CopyActions", [])
            for what, lc in [("backups", first(rule.get("lifecycle")) if tf else (rule.get("Lifecycle") or {}))] + \
                    [(f"copy {i + 1}", first(c.get("lifecycle")) if tf else (c.get("Lifecycle") or {})) for i, c in enumerate(copies)]:
                keep = lc.get("delete_after", lc.get("DeleteAfterDays"))
                if not keep:  # absent or 0: never deleted
                    findings.append(("SPK_RET_6", "mismatch", addr, f"rule {name} {what}: no delete_after, never expire", f"{bound}d max" if bound is not None else "-", "never"))
                elif bound is not None and int(keep) > bound:
                    findings.append(("SPK_RET_6", "mismatch", addr, f"rule {name} keeps {what} {keep} days; longest declared retention {longest}d plus grace {grace}d", f"{bound}d max", f"{keep}d"))
            for c in copies:
                ref = c.get("destination_vault_arn", c.get("DestinationBackupVaultArn", ""))
                dreg = arn_region(ref) if isinstance(ref, str) else None
                if not dreg:
                    vault = buckets_in(model, r["refs"].get("rule" if tf else "BackupPlan", []), None, types=("aws_backup_vault", "AWS::Backup::BackupVault"))
                    dreg = vault[0]["region"] if len(vault) == 1 else None
                if not dreg:
                    findings.append(("SPK_RES_1", "orphan", addr, f"rule {name} copies backups to a vault whose region is unknown", "-", "?"))
                elif allowed and dreg not in allowed:
                    findings.append(("SPK_RES_1", "residency", addr, f"rule {name} copies backups to {dreg}, allowed {', '.join(sorted(allowed))}", "-", dreg))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--retention", default="retention.yml")
    ap.add_argument("--plan-json", default="")
    ap.add_argument("--template", default="")
    ap.add_argument("--manifest", default="")
    ap.add_argument("--region", default="")
    ap.add_argument("--fail-on", default="mismatch", choices=["none", "mismatch", "all"])
    ap.add_argument("--comment", default="")
    ap.add_argument("--output", default="")
    ap.add_argument("--name", default="", help="distinguishes the PR comment when one PR runs several checks")
    args = ap.parse_args()

    if not os.path.exists(args.retention):
        print(f"::error title=retention::{args.retention} does not exist; copy docs/examples/retention.yml")
        return 1
    with open(args.retention, encoding="utf-8") as fh:
        table = yaml.safe_load(fh) or {}
    problems = []
    if not isinstance(table, dict) or table.get("version") != 1:
        problems.append("version must be 1")
    else:
        problems += [f"unknown key {k!r}" for k in sorted(set(table) - TOP_KEYS)]
        problems += [f"unknown key defaults.{k}" for k in sorted(set(table.get("defaults") or {}) - DEFAULT_KEYS)]
        if not isinstance(table.get("stores") or {}, dict):
            problems.append("stores must be a mapping")
    if problems:
        print(f"::error title=retention::{args.retention}: {'; '.join(problems)} (docs/retention.md)")
        return 1
    stores = table.get("stores") or {}
    defaults = table.get("defaults") or {}
    allowed = {str(x) for x in defaults.get("allowed_regions", [])}
    grace = days(defaults.get("backup_expiry_grace", "0d")) or 0

    region = args.region
    if args.plan_json and args.template:
        print("::error title=retention::give --plan-json or --template, not both")
        return 1
    if args.plan_json:
        with open(args.plan_json, encoding="utf-8") as fh:
            model = Model.from_plan(json.load(fh), region)
    elif args.template:
        if args.manifest and os.path.exists(args.manifest) and not region:
            # The stack whose templateFile is this template; an environment-agnostic
            # stack (aws://unknown-account/unknown-region) has no region: pass --region.
            with open(args.manifest, encoding="utf-8") as fh:
                stacks = [a for a in (json.load(fh).get("artifacts") or {}).values() if a.get("type") == "aws:cloudformation:stack"]
            mine = [a for a in stacks if (a.get("properties") or {}).get("templateFile") == os.path.basename(args.template)]
            for art in mine or (stacks if len(stacks) == 1 else []):
                env = art.get("environment", "")
                if env.startswith("aws://") and not env.endswith("/unknown-region"):
                    region = env.rsplit("/", 1)[-1]
        with open(args.template, encoding="utf-8") as fh:
            model = Model.from_template(json.load(fh), region)
    else:
        print("::error title=retention::give --plan-json or --template")
        return 1

    findings, rows = [], []
    for key, spec in stores.items():
        spec = spec or {}
        before = len(findings)
        got = check_store(model, key, spec, findings)
        status = "ok" if len(findings) == before else findings[-1][1]
        rows.append((key, spec.get("retention", ""), spec.get("mechanism", ""), got if got is not None else "-", status))

    by_key = {model.key(k) or k: (spec or {}) for k, spec in stores.items()}  # CDK paths resolve to logical ids

    check_unlisted(model, by_key, args.retention, findings, rows)
    check_residency(model, by_key, allowed, findings)
    check_backups(model, stores, allowed, grace, findings)

    failing = {"none": set(), "mismatch": {"mismatch", "missing"}, "all": {"mismatch", "missing", "residency", "orphan"}}[args.fail_on]
    errors = [f for f in findings if f[1] in failing]
    for pid, kind, addr, msg, declared, got in findings:
        level = "error" if kind in failing else "warning"
        print(f"::{level} title={pid}::{addr}: {msg}")

    lines = [f"## Retention check: {len(stores)} store(s) declared, {len(rows)} row(s), {len(findings)} finding(s), {len(errors)} failing (fail-on: {args.fail_on})", "",
             "| Store | Declared | Mechanism | Implemented | Status |", "|---|---|---|---|---|"]
    lines += [f"| `{k}` | {d} | {m} | {g} | {'**' + s + '**' if s != 'ok' else 'ok'} |" for k, d, m, g, s in rows]
    if findings:
        lines += ["", "| Policy | Resource | Finding |", "|---|---|---|"] + [f"| `{p}` | `{a}` | {m} |" for p, _, a, m, _, _ in findings]
    lines += ["", f"Allowed regions: {', '.join(sorted(allowed)) or 'any'}; backup expiry grace {grace}d. Mechanisms and the backup-expiry position: docs/retention.md (#120); stores named as in the asset inventory (#115) and ropa.yml (#119)."]
    text = "\n".join(lines) + "\n"
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a", encoding="utf-8") as fh:
            fh.write(text)
    print(text)
    if args.comment:
        with open(args.comment, "w", encoding="utf-8") as fh:
            fh.write(f"<!-- retention-check{':' + args.name if args.name else ''} -->\n" + text)
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            fh.write(f"store-count={len(stores)}\nfinding-count={len(findings)}\nerror-count={len(errors)}\n")
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump({"rows": [dict(zip(("store", "declared", "mechanism", "implemented", "status"), r)) for r in rows],
                       "findings": [dict(zip(("policy", "kind", "resource", "message", "declared", "implemented"), f)) for f in findings],
                       "errors": len(errors)}, fh, indent=1)
            fh.write("\n")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
