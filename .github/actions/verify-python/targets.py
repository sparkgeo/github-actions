#!/usr/bin/env python3
"""mutmut 3 target names for the changed functions in census.json (issue #125).

Usage: targets.py census.json > mutmut-targets.txt

mutmut names a module-level function "pkg.mod.x_func" and a method
"pkg.mod.xǁClassǁmethod", and drops a leading "src." from the module. Only
the functions census.py counted as changed are targeted; nested functions are
not mutated on their own. Prints one wildcard pattern per line.
"""

import ast
import json
import sys


def main():
    with open(sys.argv[1], encoding="utf-8") as fh:
        rows = json.load(fh)
    wanted = {(r["file"], r["line"]) for r in rows}
    out = set()
    for f in sorted({r["file"] for r in rows}):
        mod = f[:-3].replace("/", ".")
        mod = mod[4:] if mod.startswith("src.") else mod
        mod = mod[:-9] if mod.endswith(".__init__") else mod
        with open(f, encoding="utf-8", errors="ignore") as fh:
            tree = ast.parse(fh.read())
        for n in tree.body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and (f, n.lineno) in wanted:
                out.add(f"{mod}.x_{n.name}*")
            elif isinstance(n, ast.ClassDef):
                for m in n.body:
                    if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and (f, m.lineno) in wanted:
                        out.add(f"{mod}.xǁ{n.name}ǁ{m.name}*")
    print("\n".join(sorted(out)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
