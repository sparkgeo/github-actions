#!/usr/bin/env python3
"""Redact OpenTofu plan JSON before it leaves the plan job (issue #287).

Usage: redact.py <plans-dir>

Rewrites every <plans-dir>/**/plan.json in place, so the price job and the
artefact between the two jobs never hold a sensitive value:

- resource_drift (Infracost does not read it) and each change's
  generated_config (HCL that tofu writes for an import, literals included)
  are dropped whole;
- resource_changes and output_changes: every value under a before_sensitive
  or after_sensitive mark becomes null;
- planned_values and prior_state: every value under a resource's
  sensitive_values mark, and every output marked sensitive, becomes null;
- resource values (before, after, planned_values, prior_state): attributes
  that often carry secrets without a sensitive mark and that Infracost does
  not price by (UNPRICED_SECRET_KEYS: user_data, Lambda environment, ECS
  container definitions and the like) become null at any depth;
- variables: the value of a variable the configuration declares sensitive
  becomes null; other variable values stay;
- configuration: every constant_value (literals written in the code, such as
  a provider access_key or a password argument) and every sensitive variable
  default becomes null, except a provider's region, which Infracost prices
  by. References between resources are kept.

Infracost prices from the planned attributes (instance types, sizes,
regions), which OpenTofu does not mark sensitive. A symlink, or a file that is
not a plan, stops the run: the plan job must not hand over what it cannot
redact. Prints the count of values redacted per file.

Standard library only; run with python3 -I.
"""

import json
import os
import sys

REDACTED = None
KEEP_PROVIDER_LITERALS = {"region"}
# shortcut: a fixed list of names, not every place a provider can hold a
# secret; extend it when a resource type turns up with one.
UNPRICED_SECRET_KEYS = {
    "user_data", "user_data_base64", "environment", "container_definitions",
    "secret_string", "secret_binary", "private_key", "certificate_body",
}


def unpriced(value):
    """value with every UNPRICED_SECRET_KEYS attribute nulled at any depth; returns (value, count)."""
    n = 0
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if k in UNPRICED_SECRET_KEYS and v not in (None, [], {}, ""):
                out[k] = REDACTED
                n += 1
            else:
                out[k], c = unpriced(v)
                n += c
        return out, n
    if isinstance(value, list):
        out = []
        for v in value:
            v, c = unpriced(v)
            out.append(v)
            n += c
        return out, n
    return value, 0


def masked(value, mask):
    """value with every part under a true mask replaced; returns (value, count)."""
    if mask is True:
        return REDACTED, (0 if value is None else 1)
    if isinstance(mask, dict) and isinstance(value, dict):
        n = 0
        out = dict(value)
        for k, m in mask.items():
            if k in out:
                out[k], c = masked(out[k], m)
                n += c
        return out, n
    if isinstance(mask, list) and isinstance(value, list):
        n = 0
        out = list(value)
        for i, m in enumerate(mask[:len(out)]):
            out[i], c = masked(out[i], m)
            n += c
        return out, n
    return value, 0


def change(ch):
    n = 0
    if not isinstance(ch, dict):
        return 0
    for side in ("before", "after"):
        if f"{side}_sensitive" in ch and side in ch:
            ch[side], c = masked(ch[side], ch[f"{side}_sensitive"])
            n += c
        if side in ch:
            ch[side], c = unpriced(ch[side])
            n += c
    return n


def module(mod):
    """planned_values / prior_state module: resources' sensitive_values, then child modules."""
    n = 0
    if not isinstance(mod, dict):
        return 0
    for r in mod.get("resources") or []:
        if isinstance(r, dict) and "values" in r:
            r["values"], c = masked(r["values"], r.get("sensitive_values", {}))
            n += c
            r["values"], c = unpriced(r["values"])
            n += c
    for child in mod.get("child_modules") or []:
        n += module(child)
    return n


def outputs(outs):
    n = 0
    for o in (outs or {}).values():
        if isinstance(o, dict) and o.get("sensitive") and o.get("value") is not None:
            o["value"] = REDACTED
            n += 1
    return n


def literals(node, keep=()):
    """Null every constant_value under node, except expressions named in keep at this level."""
    n = 0
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "constant_value":
                if v is not None:
                    node[k] = REDACTED
                    n += 1
            elif k in keep:
                continue
            else:
                n += literals(v)
    elif isinstance(node, list):
        for v in node:
            n += literals(v)
    return n


def config_module(mod):
    """Sensitive variable defaults, then every literal in resources, module calls and outputs."""
    n = 0
    if not isinstance(mod, dict):
        return 0
    for var in (mod.get("variables") or {}).values():
        if isinstance(var, dict) and var.get("sensitive") and var.get("default") is not None:
            var["default"] = REDACTED
            n += 1
    for key in ("resources", "outputs"):
        n += literals(mod.get(key))
    for call in (mod.get("module_calls") or {}).values():
        if isinstance(call, dict):
            n += literals(call.get("expressions"))
            n += literals(call.get("count_expression")) + literals(call.get("for_each_expression"))
            n += config_module(call.get("module"))
    return n


def redact(plan):
    n = 0
    if plan.pop("resource_drift", None):
        n += 1
    for rc in plan.get("resource_changes") or []:
        if isinstance(rc, dict):
            ch = rc.get("change")
            if isinstance(ch, dict) and ch.pop("generated_config", None):
                n += 1
            n += change(ch)
    for oc in (plan.get("output_changes") or {}).values():
        n += change(oc)
    pv = plan.get("planned_values") or {}
    n += module(pv.get("root_module")) + outputs(pv.get("outputs"))
    ps = (plan.get("prior_state") or {}).get("values") or {}
    n += module(ps.get("root_module")) + outputs(ps.get("outputs"))

    conf = plan.get("configuration") or {}
    sensitive_vars = {name for name, v in ((conf.get("root_module") or {}).get("variables") or {}).items()
                      if isinstance(v, dict) and v.get("sensitive")}
    for name, var in (plan.get("variables") or {}).items():
        if name in sensitive_vars and isinstance(var, dict) and var.get("value") is not None:
            var["value"] = REDACTED
            n += 1
    for p in (conf.get("provider_config") or {}).values():
        if isinstance(p, dict):
            exprs = p.get("expressions") or {}
            n += literals(exprs, keep=KEEP_PROVIDER_LITERALS)
    n += config_module(conf.get("root_module"))
    return n


def main():
    if len(sys.argv) != 2:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    root = sys.argv[1]
    files = 0
    for dirpath, dirnames, filenames in os.walk(root):
        for d in dirnames:
            if os.path.islink(os.path.join(dirpath, d)):
                print(f"::error title=infracost::{os.path.join(dirpath, d)} is a symlink; not redacted")
                return 1
        for f in filenames:
            path = os.path.join(dirpath, f)
            if os.path.islink(path):
                print(f"::error title=infracost::{path} is a symlink; not redacted")
                return 1
            if f != "plan.json":
                continue
            try:
                with open(path) as fh:
                    plan = json.load(fh)
                if not isinstance(plan, dict) or "format_version" not in plan:
                    raise ValueError("not a plan")
            except (OSError, ValueError) as e:
                print(f"::error title=infracost::{path}: {e}; not redacted")
                return 1
            n = redact(plan)
            with open(path, "w") as fh:
                json.dump(plan, fh)
            files += 1
            print(f"{os.path.relpath(path, root)}: {n} value(s) redacted")
    print(f"redacted {files} plan(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
