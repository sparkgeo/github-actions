// Boundary-contract AST check (verify-ts, issue #127).
//
// Usage: node entrypoints.mjs <project dir> <files.txt> <out.json>
//
// Parses each listed file with the project's own `typescript` and reports its
// exported functions (declarations and exported const arrow/function
// expressions). A parameter is untrusted when it has no type annotation or is
// typed `unknown` or `any`. A function is validated when its own body (not a
// nested callback) passes every untrusted parameter, or a value derived from
// it, to a schema parser: a `parse`, `safeParse`, `parseAsync` or
// `safeParseAsync` the type checker resolves to zod's or valibot's own
// declarations, so a project method that merely shares the name (an identity
// `parse`, `JSON.parse`, `qs.parse`) does not count. A `safeParse*` whose
// result is dropped, or a `parseAsync` neither awaited nor used, does not
// count either. An exported function with an untrusted parameter and no such
// parse is an unvalidated entry point. Branded types (`.brand<`, `__brand`)
// are counted.
import { createRequire } from "node:module";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

const [projectDir, listFile, outFile] = process.argv.slice(2);
const require = createRequire(path.join(path.resolve(projectDir), "package.json"));
const ts = require("typescript");
const PARSERS = new Set(["parse", "safeParse", "parseAsync", "safeParseAsync"]);
const SCHEMA_LIB = /[\\/]node_modules[\\/](zod|valibot)[\\/]/;

const files = readFileSync(listFile, "utf8").split("\n").map((l) => l.trim()).filter(Boolean);
// One program over the listed files with the project's tsconfig, so a schema
// imported from another module still resolves to its library declaration.
let options = { allowJs: true, module: ts.ModuleKind.CommonJS, moduleResolution: ts.ModuleResolutionKind.NodeJs, target: ts.ScriptTarget.Latest, jsx: ts.JsxEmit.Preserve };
const cfg = ts.findConfigFile(path.resolve(projectDir), ts.sys.fileExists);
if (cfg) {
  const r = ts.readConfigFile(cfg, ts.sys.readFile);
  if (!r.error) options = ts.parseJsonConfigFileContent(r.config, ts.sys, path.dirname(cfg)).options;
}
const program = ts.createProgram(files.map((f) => path.resolve(projectDir, f)).filter((f) => existsSync(f)), { ...options, noEmit: true });
const checker = program.getTypeChecker();

// the declarations a call resolves to (signature first, then the callee's symbol)
function declarations(call) {
  const d = checker.getResolvedSignature(call)?.getDeclaration();
  if (d) return [d];
  const c = call.expression;
  let sym = checker.getSymbolAtLocation(ts.isPropertyAccessExpression(c) ? c.name : c);
  if (sym && sym.flags & ts.SymbolFlags.Alias) sym = checker.getAliasedSymbol(sym);
  return sym?.declarations ?? [];
}

// the parser's name when the call is zod's or valibot's own parse, else ""
function schemaParser(call) {
  for (const d of declarations(call)) {
    const name = ts.getNameOfDeclaration(d)?.getText() ?? "";
    if (PARSERS.has(name) && SCHEMA_LIB.test(d.getSourceFile().fileName)) return name;
  }
  return "";
}

// false when the call's result is thrown away: a dropped safeParse proves
// nothing, and an unawaited parseAsync rejects after the function returned
function counts(call, name) {
  let n = call, awaited = false;
  for (;;) {
    const p = n.parent;
    if (ts.isParenthesizedExpression(p)) n = p;
    else if (ts.isAwaitExpression(p)) { n = p; awaited = true; }
    else break;
  }
  const dropped = ts.isExpressionStatement(n.parent) || ts.isVoidExpression(n.parent);
  if (!dropped) return true;
  return name === "parse" || (name === "parseAsync" && awaited);
}

// visits a function's own body, not the callbacks nested in it
function walk(node, fn) {
  const visit = (n) => {
    if (ts.isFunctionLike(n) || ts.isClassLike(n)) return;
    fn(n);
    ts.forEachChild(n, visit);
  };
  ts.forEachChild(node, visit);
}

function bound(name, out = new Set()) {
  if (ts.isIdentifier(name)) out.add(name.text);
  else if (ts.isObjectBindingPattern(name) || ts.isArrayBindingPattern(name)) {
    for (const el of name.elements) if (!ts.isOmittedExpression(el)) bound(el.name, out);
  }
  return out;
}

function mentions(node, names) {
  let hit = false;
  const visit = (n) => {
    if (hit) return;
    if (ts.isIdentifier(n) && names.has(n.text)) { hit = true; return; }
    ts.forEachChild(n, visit);
  };
  visit(node);
  return hit;
}

// every untrusted parameter (or a local derived from it) reaches a counted parse
function validated(fn, untrustedParams) {
  const calls = [], decls = [];
  if (!fn.body) return false;
  walk(fn.body, (n) => {
    if (ts.isCallExpression(n)) {
      const name = schemaParser(n);
      if (name && counts(n, name)) calls.push(n);
    }
    if (ts.isVariableDeclaration(n) && n.initializer) decls.push(n);
  });
  if (!calls.length) return false;
  return untrustedParams.every((p) => {
    const names = bound(p.name);
    for (let grew = true; grew;) {
      grew = false;
      for (const d of decls) {
        if (mentions(d.initializer, names)) for (const b of bound(d.name)) if (!names.has(b)) { names.add(b); grew = true; }
      }
    }
    return calls.some((c) => c.arguments.some((a) => mentions(a, names)));
  });
}

function untrusted(params) {
  return params.filter((p) => !p.type || p.type.kind === ts.SyntaxKind.UnknownKeyword || p.type.kind === ts.SyntaxKind.AnyKeyword);
}

const isExported = (n) => (ts.getCombinedModifierFlags(n) & ts.ModifierFlags.Export) !== 0;
const out = [];
for (const f of files) {
  let text;
  try {
    text = readFileSync(path.resolve(projectDir, f), "utf8");
  } catch {
    continue;
  }
  const sf = program.getSourceFile(path.resolve(projectDir, f));
  if (!sf) continue;
  const fns = [];
  const add = (name, node, fn) => {
    const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
    const bad = untrusted(fn.parameters);
    fns.push({ name, line, untrusted_params: bad.map((p) => p.name.getText(sf)), validated: validated(fn, bad) });
  };
  for (const st of sf.statements) {
    if (ts.isFunctionDeclaration(st) && st.name && isExported(st)) add(st.name.text, st, st);
    if (ts.isVariableStatement(st) && isExported(st)) {
      for (const d of st.declarationList.declarations) {
        if (d.initializer && (ts.isArrowFunction(d.initializer) || ts.isFunctionExpression(d.initializer)) && ts.isIdentifier(d.name)) {
          add(d.name.text, d, d.initializer);
        }
      }
    }
  }
  const branded = (text.match(/\.brand<|__brand/g) || []).length;
  out.push({ file: f, functions: fns, branded, unvalidated: fns.filter((x) => x.untrusted_params.length && !x.validated).map((x) => x.name) });
}
writeFileSync(outFile, JSON.stringify(out, null, 1));
const n = out.reduce((a, f) => a + f.unvalidated.length, 0);
console.log(`  ${out.length} file(s) checked, ${out.reduce((a, f) => a + f.functions.length, 0)} exported function(s), ${n} unvalidated entry point(s)`);
