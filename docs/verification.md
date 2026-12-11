# Program verification: the ladder, the map, the verdicts

SecOps plan Step 39 (issue #132, parent #124). Testing shows the presence of bugs; this step climbs a ladder from executable contracts and property tests, through symbolic execution and deductive verification, to model checking and machine-checked proof, on every pull request. The repository's `verify.yml` says which rung covers which path; every `verify-*.yml` reads it and reports in the same vocabulary. Two tiers are named here and never mixed: the plan's **Baseline / Standard / Advanced** (what a repository has adopted) and the review brief's **PR risk tier 0 / 1 / 2** (computed per PR from the paths it touches, `TIER_RULES`; it decides how much review a PR gets, not which rung is a gate).

## 1. The ladder

| Rung | What it is | Language workflow | Becomes a gate at |
|---|---|---|---|
| `boundary-contracts` | Validated types at the edges: `zod`/`valibot` schemas, Pydantic models, a trailing `assert`. For glue code this is the last rung. | #125, #127 | Baseline (presence, advisory) → Standard (mapped paths) |
| `contracts` | Executable pre- and postconditions on public functions: `icontract`, `deal`, PEP 316 docstrings. A checker needs a claim to refute; without one nothing above says anything. | #125 | Standard on high-risk paths; any tier with `strict-high-risk` |
| `properties` | Property-based tests: Hypothesis, `rapid`/`quick`, `fast-check`; one property per acceptance criterion. | #125, #126, #127 | Baseline (tests run) → Standard (present on high-risk paths) |
| `fuzz` | Coverage-guided counterexample search: `go test -fuzz` per `Fuzz*` target, 45 s on a PR; the long run is #76 with the same corpus. | #126 | Baseline (a crasher blocks) |
| `symbolic` | CrossHair explores the paths a contract admits; a counterexample is a proof the contract is false. | #125 | Baseline (counterexample blocks) → Standard ("Not confirmed" blocks on high-risk paths) |
| `static` | The strictest type checker flags (`tsc --strict --noUncheckedIndexedAccess --exactOptionalPropertyTypes`, `mypy --strict`), `go vet`, `staticcheck`, `nilaway`, `errcheck`. | #125, #126, #127 | Baseline (`go vet`, `mypy`) → Standard (the rest; TypeScript errors with `strict-high-risk`) |
| `model-based` | Every path of an XState machine generated with `@xstate/graph` and executed. | #127 | Standard |
| `dafny` | Deductive verification of a shared core, compiled to Python, Go and JavaScript and drift-checked. | #128 | Standard |
| `gobra` | Deductive verification of pure Go packages. | #129 | Standard |
| `tla`, `alloy` | Model checking of a design: TLC over a spec with a sibling `.cfg`, Alloy over an assertion. The model, not the implementation. | #130 | Standard |
| `lean`, `kani` | Machine-checked proof (Lean 4 with Mathlib, `--wfail`); bounded model checking of Rust (`kani::proof`). | #131 | Advanced |

Refute before prove: Baseline tools search for counterexamples, so a counterexample blocks and a clean run is bounded confidence. Standard and Advanced tools prove, so "Not confirmed" and `sorry` fail there.

## 2. Reading verdicts

The wording is the brief's; the workflows print it verbatim.

| Tool | Verdict | Meaning | Do |
|---|---|---|---|
| CrossHair | `error: false when calling f(1) (which returns 1)` (counterexample) | a concrete input on which the stated contract is false; either the contract or the code is wrong, the PR decides which | fix one of them; blocks |
| CrossHair | `Confirmed over all paths` (exhausted) | CrossHair explored every symbolic path it could model: as strong as it gets short of a proof | nothing |
| CrossHair | `Not confirmed` | budget ran out or an opaque call (C extension, I/O) stopped the exploration; bounded confidence | raise `per_condition_timeout` (45 s) before `per_path_timeout` (3 s); most "not confirmed" are budget, not capability; or move the contract to a pure boundary |
| `crosshair diffbehavior` | `differs` | the refactored function returns something else than base on some input (shown) | decide whether the change was intended; advisory, `refactor` label only |
| `crosshair diffbehavior` | `agrees (within budget)` | no difference found in the budget | nothing |
| `crosshair diffbehavior` | `unsupported` | the symbolic tracer could not follow it (decorators, relative imports) | compare the undecorated implementation or skip |
| Go fuzz | a new file under `testdata/fuzz/<Fuzz name>/` (crasher) | a concrete input that panics or fails; replayed by every future `go test` | commit it with the fix; blocks |
| Go | `go vet` findings | static invariants broken in changed packages | fix; blocks |
| TypeScript | errors in changed files under the strictest flags | the file this PR touched does not hold under `--strict --noUncheckedIndexedAccess --exactOptionalPropertyTypes` (errors elsewhere are counted, not charged) | fix; advisory until `strict-high-risk`, then blocks |
| Dafny | `dafny verify` non-zero | a postcondition, invariant or termination proof failed for the Dafny source (not for hand-written code) | fix the proof or the spec; blocks at Standard |
| TLC | a trace | a sequence of states from the initial state to an invariant violation; the model is wrong or the design is | read the trace bottom-up; blocks at Standard |
| Lean 4 | build failure under `--wfail` | an unfinished proof (`sorry`) or a type error; `--wfail` turns the `sorry` warning into a failure | finish the proof; blocks at Advanced |
| Kani | `VERIFICATION:- FAILED` | a reachable panic or a failed harness within the bound | fix; blocks |
| Alloy | an instance | the analyzer found a model that violates the assertion within the scope | read the instance; blocks at Standard |

## 3. Where it pays off here, and where to stop

Worth every rung: CRS transforms, geometry predicates, tile and cell index arithmetic (XYZ, quadkey, H3, S2), antimeridian and pole handling, unit conversions, allocation and pricing. These are pure, small, and wrong in ways tests rarely find. Glue code (handlers, clients, config) gets `boundary-contracts` and nothing more: a validated type at the edge, then stop. The map encodes the decision: `risk: high` paths list the rungs, `risk: low` paths list `boundary-contracts` only.

## 4. Opaque boundaries

CrossHair, Dafny and Lean see Python, Dafny and Lean. A C extension (GEOS, PROJ, NumPy), cgo, or WASM is opaque: a contracted function that calls it is checked up to the call, and the census marks the function "opaque boundary", not failing. Put the contract at the language boundary: the pure function that prepares the input and interprets the output, with the extension call in between. Properties still run through the extension, so the pair (contract on the wrapper, property through the call) is the pattern.

## 5. `verify-brief.yml`, `review-brief.yml` and these workflows

The plan keeps two self-contained reference workflows beside each other, uncommitted and configured by `env` (`HIGH_RISK_GLOBS`, `CROSSHAIR_PER_PATH`, `CROSSHAIR_PER_CONDITION`, `STRICT_HIGH_RISK`): `verify-brief.yml` (one job, every rung, one rolling comment, gate last) and `review-brief.yml` (lint, architecture, coverage, threat model, PR risk tier, mutation job). The workflows here decompose the verification brief into reusable, SHA-pinned pieces with the same verdicts, budgets and gate rules. A project runs one form or the other, not both. Shared conventions kept: `artifacts/` layout with `status/<tool>` exit codes and `summary.json` (schema in [`policies/verification/summary.schema.json`](../policies/verification/summary.schema.json)); one rolling PR comment per workflow, found by its first-line marker (`<!-- verify-python -->`) and edited in place (the brief's `--edit-last` would overwrite another bot's comment); SARIF upload for inline annotations (`crosshair.counterexample` error, `crosshair.not-verified` note); the gate runs last so a red build arrives with its explanation; `STRICT_HIGH_RISK` semantics (uncontracted high-risk functions and TypeScript errors advisory until flipped); raw artefacts 30 days. The brief's fallback globs are the default here when `verify.yml` is absent, so adoption needs no config on day one:

```text
**/auth/** **/permissions/** **/billing/** **/payment*/** **/pricing/** **/crypto/** **/*secret* **/*token*
**/geometry/** **/geom/** **/crs/** **/projection*/** **/transform*/** **/tiles/** **/tile*/** **/index*/** **/h3/** **/s2/** **/quadkey*
```

The list's source is `HIGH_RISK_GLOBS` in [`riskglobs.py`](../.github/actions/verify-map/riskglobs.py), shared by verify-map, verify-python, verify-ts and verify-go; `tests/verify-map/run.sh` fails if this block and the code differ. `verify-map.yml`, `verify-python.yml` (§5.1), `verify-ts.yml` (§5.2), `verify-go.yml` (§5.3), `verify-dafny.yml` (§5.4), `verify-gobra.yml` (§5.5), `verify-models.yml` (§5.6) and `verify-lean.yml` (§5.7) exist today. The verdicts, the rolling comment and the other languages' mutation testing (§2, §7, §8) are planned.
### 5.1 Python: `verify-python.yml` (#125)

Two jobs. `python` holds `contents: read` only, installs and runs the project (the brief's steps as scripts under [`.github/actions/verify-python/`](../.github/actions/verify-python/)) and uploads the artefact; `report` runs no project code, posts the brief and the SARIF with the caller's `pull-requests: write` and `security-events: write`, and gates last on `gate.json` (missing grants degrade to warnings). Call it from `pull_request` or `push`, never `pull_request_target`. Scope is the changed files since the merge base (`base...head`, as verify-map; no whole-tree fallback on a pull request), and within them only the public functions whose lines the diff touches. The scripts: `census.py` (contract census; a decorator counts only when it resolves to `icontract` or `deal` through the file's imports, so `@router.post` is not a contract; risk from `verify-map.json` keyed by repository path, else the gitignore-style `HIGH_RISK_GLOBS` fallback shared with verify-map; `opaque` lists the C-extension packages a function calls: shapely, pyproj, numpy, osgeo, rasterio, fiona), `crosshair.py` (the `--report_all` parser; SARIF rules `crosshair.counterexample` and `crosshair.not-verified`, URIs relative to the repository root), `diffbehavior.py` (`refactor` label; base copy from the merge base imported as `base_<module>`; module-level functions only; relative-import modules skipped), `targets.py` (mutmut names: `pkg.module.x_<function>*`, `pkg.module.xǁ<Class>ǁ<method>*`, leading `src.` dropped) and `summary.py` (the brief with a `<!-- verify-python -->` marker, `summary.json` with `tool: python` and only the schema's fields, `gate.json` with `tier`, `fail` and `warn`). CrossHair runs once per file, so a file that cannot be imported (exit 2, usually an import-time side effect) is listed with its `crosshair.err` and blocks instead of hiding the other files' counterexamples. Tool pins live in [`requirements.txt`](../.github/actions/verify-python/requirements.txt), which is also the constraints file for the project install, so a project's dev extra cannot move them; a failed install is a warning. Gate: a counterexample, a file CrossHair could not analyse, `mypy --strict` errors and a failing `pytest -m property` block at both tiers; an uncontracted changed public function on a high-risk path blocks at `tier: standard` or with `strict-high-risk` and warns otherwise; at `tier: standard` an unconfirmed contract on a high-risk path blocks unless the function calls a C extension (an opaque boundary, advisory); a tool output that exists but does not parse blocks. Budgets: `crosshair-budget` (900 s over all files) and `mutation-budget` (600 s over all targets); files or targets left when a budget runs out are reported as partial, not failed. `tier: standard` also runs `mutmut` on the changed functions (needs a `[tool.mutmut]` section with `source_paths`, the mutmut 3.6+ name for `paths_to_mutate`); the score is killed plus timed-out over checked mutants of those functions (not-checked mutants are left out) and `mutation-threshold` turns it into a gate. The `mutants/` cache is restored on pull requests and saved only from default-branch runs, so run the workflow on `push` to the default branch to seed it. The example in [`docs/examples/verify/python/`](examples/verify/python/) shows what each verdict looks like: `encode`/`decode` contracts come back "Not confirmed" (a string loop CrossHair cannot exhaust; the round trip is a Hypothesis property instead), `child` is "Confirmed over all paths".

### 5.2 TypeScript: `verify-ts.yml` (#127)

The brief's "TypeScript / JavaScript" step as `ts.py` (same `ts.json` fields: `tsc`, `tsc_errors_all`, `tsc_errors_changed`, `changed`, `test_files`, `property_files`, `schema_files`; install with scripts disabled), plus what the brief leaves out, all from the project's own `node_modules` (nothing installed on the fly):

| Check | How | Baseline | Standard |
|---|---|---|---|
| Strict types | `tsc --noEmit --strict --noUncheckedIndexedAccess --exactOptionalPropertyTypes`; errors in changed files only | advisory (`strict-high-risk` blocks) | blocking |
| Lint | the project's `eslint.config.*`; without one, typescript-eslint `strictTypeChecked` plus `switch-exhaustiveness-check` (the `never` check) | blocking | blocking |
| Boundary contracts | `entrypoints.mjs` parses mapped changed files with the TypeScript compiler API: an exported function taking `unknown`, `any` or an untyped parameter must call a schema parser: a `parse`/`parseAsync`/`safeParse` call that the type checker resolves to zod or valibot, given the parameter or a value derived from it, not inside a nested function, with a `safeParse` result that is used; branded types counted | advisory | blocking |
| Properties | a high-risk changed module that no test file imports with `fc.assert`/`fc.property`/`fc.asyncProperty`/`fc.check` | advisory | blocking |
| Model-based tests | every exported XState machine in a mapped changed file: `@xstate/graph` `getSimplePaths`, each path executed on a fresh actor (final value and context must match, no error); unreached states reported | off | blocking on a failed path |
| Mutation | Stryker on the mapped changed files; score = (killed + timeout) / (killed + timeout + survived + no coverage); HTML report in the artefact | off | advisory; `mutation-threshold` gates |

A machine whose context grows without bound (a retry counter) needs a traversal bound: export `<machineName>Graph` with `@xstate/graph` options (`stopWhen`, `events`) beside it, as [`upload.machine.ts`](examples/verify/ts/src/upload.machine.ts) does. Without one, a traversal past `xstate-state-limit` states is retried keyed on the state value only and the brief says so. In the example, the fast-check property "in-range longitudes are unchanged" found that `wrapLongitude(-0)` returned `0`; the fix is in the code, the property stays.

Two jobs, as §5.1: `ts` holds `contents: read` only, installs (scripts disabled) and runs the project's tools, and uploads the artefact; `report` runs no project code, posts the brief (first line `<!-- verify-ts -->`, edited in place) with the caller's `pull-requests: write`, and gates last on `gate.json`. Call it from `pull_request` or `push`, never `pull_request_target`. Scope is the changed files since the merge base (`base...head`; no whole-tree fallback on a pull request). `summary.json` carries `tool: ts` and only the fields this run owns (`ts_errors_changed`, `ts_property_files`, `ts_no_property_high_risk`, `eslint_errors`, `unvalidated_entry_points`, `xstate_paths`, `xstate_failures`, `mutation_score`); risk comes from `verify-map.json` keyed by repository path (the working directory's prefix is added), else the shared gitignore-style `HIGH_RISK_GLOBS`. Further gate rules: ESLint that exits 2 (config or parser error) blocks rather than reading as clean; a machine module that cannot be imported blocks, and the other modules still run; a path that needs an event the actor raises itself (`xstate.after.*`, `xstate.done.*`, `xstate.error.*`) is skipped and counted, not failed; a non-zero `mutation-threshold` with no Stryker score blocks; `tsc` that exits non-zero with no file errors (a config or CLI error) is treated like tsc errors, not as clean; an artefact that exists but does not parse blocks; the XState run is capped at 600 s. One call per workflow run: the artefact name and the comment marker carry no per-directory key. A property counts for a module when a fast-check test imports it by a relative path (aliases such as `@/geometry` are not resolved). The tools are the project's own, pinned by its lockfile, so a pull request that changes `package.json`, the lockfile or `eslint.config.*` changes its own checker: review those files with that in mind.

### 5.3 Go: `verify-go.yml` (#126)

The brief's "Go" step with pinned tools (`staticcheck` v0.8.2, `nilaway` v0.0.0-20260918162853-acb8859b9031, `errcheck` v1.30.0, `gremlins` v0.6.0; the brief installs `@latest`). `go.json` keeps the brief's fields (`vet`, `staticcheck`, `nilaway`, `vet_lines`, `staticcheck_lines`, `nilaway_lines`, `fuzz_targets`, `crashers`, `property_files`).

| Check | How | Baseline | Standard |
|---|---|---|---|
| Static invariants | `go vet` on the changed packages | blocking | blocking |
| Static analysis | `staticcheck`, `nilaway`, `errcheck` | advisory | blocking |
| Fuzz targets present | `fuzzcover.go` (go/ast): every exported function in a mapped changed file is called by a `Fuzz*` target of its package, including from an external `_test` package | blocking | blocking |
| Per-PR fuzz | `go test -run='^$' -fuzz='^<target>$' -fuzztime=<fuzz-time>` per target under `timeout 120`; crashers are new files under `testdata/fuzz/`, found by listing before and after; each gets a `go test -run='^<target>/<file>$' ./<pkg>` line in the comment and a copy in the artefact | crasher blocks | crasher blocks |
| Properties | `rapid.Check` / `quick.Check` calls in the changed packages' tests; a high-risk package without one | advisory | blocking |
| Corpus hygiene | a committed `testdata/fuzz/<Name>/<file>` must name a `Fuzz*` target of that package and be a `go test fuzz v1` file | advisory | blocking |
| Mutation | `gremlins unleash --timeout-coefficient 20` per mapped package; score = (killed + timed out) / (killed + timed out + lived + not covered) | off | advisory; `mutation-threshold` gates |

**Corpus convention, shared with the scheduled fuzz workflow (#76, PR #206).** Go keeps two corpora: the committed seed corpus in each package's `testdata/fuzz/<FuzzName>/` (replayed by every `go test`, where crashers belong once fixed) and the generated corpus in `$(go env GOCACHE)/fuzz`. Both workflows cache the same path list (`~/.cache/go-build/fuzz`, `<working-directory>/fuzz/corpus`; the committed `testdata/fuzz` stays with git, so a restore never overwrites a file the PR changed or replays an old crasher as committed) under the `fuzz-go-` key prefix; `verify-go.yml` keys on a hash of the committed corpus plus the run and restores any `fuzz-go-` entry. Pull requests only restore; the cache is saved from runs on the default branch (a cache saved on a pull request ref is visible to that pull request only, and PR-generated inputs must not seed other runs). So the nightly long run seeds PR runs, not the other way round. A crasher from either is fixed in the PR that commits it under `testdata/fuzz/<FuzzName>/`.

Two jobs, as §5.1: `go` holds `contents: read` only, builds and runs the PR's code (vet, tests, fuzz targets, gremlins) and uploads the artefact; `report` runs no project code, posts the brief (first line `<!-- verify-go -->`, edited in place) with the caller's `pull-requests: write`, and gates last on `gate.json`. Call it from `pull_request` or `push`, never `pull_request_target`. Scope is the changed files since the merge base (`base...head`; no whole-tree fallback on a pull request); risk comes from `verify-map.json` keyed by repository path (the module's prefix is added), else the shared gitignore-style `HIGH_RISK_GLOBS`. `summary.json` carries `tool: go` and only `go_vet`, `go_crashers`, `go_fuzz_targets`, `go_uncovered`, `mutation_score` and `strict`. Further gate rules: staticcheck, nilaway or errcheck exiting other than 0 or 1 blocks as "did not finish"; an artefact that exists but does not parse blocks; at tier standard a non-zero `mutation-threshold` with mapped packages and no gremlins score blocks.

### 5.4 Dafny: `verify-dafny.yml` (#128)

**Build layout.** Proven sources live in one directory (`source-dir`, default `verified/`); each target's compiled output is committed where that language's code imports it (`output-dirs`), and nobody edits it by hand. The workflow verifies every `.dfy` under `verify-root` with `--verification-time-limit 60` (the brief's whole-tree rule), then runs `dafny translate <target> --no-verify` into a temp directory and diffs: a generated file missing from or different in the committed directory fails the build, and the regenerated tree is in the artefact to copy back. Files only in the committed directory are allowed, so `go.mod`, `package.json` and consumer tests sit beside the generated code.

| Target | Committed directory holds | Runtime | Consumer |
|---|---|---|---|
| `py` | `<name>-py/` contents: one module per Dafny module, `_dafny/`, `System_/` | bundled (`--include-runtime`) | `import Quadkey`; `Quadkey.default__.EncodeChecked(...)` |
| `go` | `<name>-go/` contents plus your `go.mod` (its `module` line becomes `--go-module-name`) | `github.com/dafny-lang/DafnyRuntimeGo/v4`, required in `go.mod` (the bundled Go runtime imports a bare `dafny` package and does not build in module mode); `goimports` installed pinned | `Quadkey.Companion_Default___.EncodeChecked(...)` |
| `js` | `<name>.js (`<name>` is the `output-name` input, default `verified`)` (a script, not a module) | bundled, plus `bignumber.js` from npm | wrap once: `new Function("require", src + "return { Quadkey };")(require)` |

The pinned release is `dafny-4.11.0-x64-ubuntu-22.04.zip` (bundled .NET runtime and Z3), checked against a recorded SHA-256 because the release publishes none; another version needs `dafny-sha256`. The target languages' normal test jobs (`test-python.yml` #71, `test-go.yml` #73, `test-node.yml` #72) run the consumers; the example's three run in this repository's CI.

Two jobs, as §5.1: `dafny` holds `contents: read` only, installs the pinned release, verifies and translates, and uploads the artefact; `report` runs nothing from the PR, posts the brief (first line `<!-- verify-dafny -->`, edited in place) with the caller's `pull-requests: write`, and gates last on `gate.json`. Call it from `pull_request` or `push`, never `pull_request_target`. On drift the brief carries the exact `dafny translate` command per target, and the regenerated tree is in the artefact under `generated/<target>`. `summary.json` carries `tool: dafny` and only `dafny`, `dafny_timeouts`, `dafny_drift` and `strict`; an artefact that exists but does not parse blocks.

**SMT timeouts.** A time out is not a counterexample: Z3 gave up. Before raising the limit, find which obligation is slow with `dafny verify --isolate-assertions --filter-symbol <Name>` and give the solver the step it cannot find, as a lemma called at that point. The example needed three, each a typical cause: nonlinear arithmetic (`HalfPlusBit`: `x == 2 * (x / 2) + x % 2`), a bound through division (`HalfBound`: `x < Pow2(zoom)` implies `x / 2 < Pow2(zoom - 1)`), and a recursive function the solver kept unrolling inside quantifiers (`Pow2` made `opaque`, with `Pow2Step` exposing one level). With them the module verifies in about a second; without them `RoundTrip` timed out at 60 s.

### 5.5 Gobra: `verify-gobra.yml` (#129)

Packages come from the `packages` input, or from the changed non-test `.go` files whose `verify.yml` entry carries the `gobra` rung (a rung on a `go` path in the map, not a separate tool). Each runs in the digest-pinned `ghcr.io/viperproject/gobra` image (v26.02, OpenJDK 21) as `java -jar /gobra/gobra.jar -p <pkg> -m <module from go.mod> -I . --backend VSWITHSILICON --cacheFile /cache/cache.json` with no network, no capabilities and the module mounted read-only. Each package runs under the workflow's `timeout-minutes` (default 20), and all packages together under `verify-timeout-minutes` (default 45, below the 60-minute job timeout); a package not reached blocks as "no result". A `packages` entry that is not a directory, or a path outside the module, blocks. Errors are annotated at the annotation line and sorted into three categories:

| Category | Means | Gate |
|---|---|---|
| verification | Viper could not prove an obligation: a postcondition, assertion, call precondition, permission or loop invariant | blocks |
| typecheck | Gobra rejected the annotated program before verifying: ghost code calling an impure function, a non-`pure` function in a contract, Go outside the subset | blocks |
| unsupported | Gobra's parser or loader does not accept the Go: generics, an import it cannot resolve (`reflect` and most of the standard library have no Gobra stubs) | blocks; advisory with `fail-on-unsupported: false` |

Write annotated code as small pure functions over basic types. Gobra reserves `by`, `ghost`, `pure` and other specification keywords, so they cannot be Go identifiers in a verified package. Contracts may only call functions marked `//@ pure` (with `//@ decreases`), and there is no `<==>` (write `(a) == (b)`).

**Runtime.** The image is 695 MB, about 20 to 30 s to pull. JVM start and Gobra's setup take about 3 s per package. The example's four functions verify in about 5 s in total. Budget from there: a package of a few dozen annotated functions over integers stays within a minute or two. Quantifiers over slices and heap permissions are what grow it. Split by package before raising `timeout-minutes`. The Viper cache only works with the ViperServer backends (`VSWITHSILICON`, the default; plain `SILICON` writes no cache). The workflow restores the cache into `RUNNER_TEMP`, outside the checked-out tree (a `.gobra/cache.json` committed in a PR is never read), keyed on the hash of the module's `.go` files with a `gobra-` prefix fallback, so unchanged methods are skipped. Only default-branch runs save it, so a pull request cannot seed another run.

Two jobs, as §5.1: `gobra` holds `contents: read` only, runs the image and uploads the artefact; `report` runs nothing from the PR, posts the brief (first line `<!-- verify-gobra -->`, edited in place) with the caller's `pull-requests: write`, and gates last on `gate.json`. Call it from `pull_request` or `push`, never `pull_request_target`. `summary.json` carries `tool: gobra` and only `gobra`, `gobra_unsupported` and `strict`; a result that does not parse blocks.

### 5.6 Models: `verify-models.yml` (#130)

TLA+ with TLC follows the brief: every `.tla` with a sibling `.cfg` (no `.cfg`, skipped), `tlc2.TLC -workers auto -config <cfg>` under `timeout 480`. It differs in two places: the jar is `tla2tools.jar` v1.7.4, checked against a recorded SHA-256 (the brief fetches `releases/latest`), and it runs on a pinned Temurin 21. Apalache v0.62.3 (`use-apalache`) checks the same spec symbolically up to `--length` steps. It needs `\* @type:` annotations on constants and variables, which TLC ignores. Alloy 6.2.0 runs every `check` and `run` in each `.als`:

| Result | Means | Gate |
|---|---|---|
| TLC invariant or property violated, deadlock | a reachable behaviour breaks the claim; the trace (state, action, changed variables) is in the comment | blocks |
| TLC time out | the state space did not fit in 480 s; shrink the constants in the `.cfg` | blocks |
| Alloy `check` with an instance | a counterexample within the scope; the instance is in the comment | blocks (unless `expect 1`) |
| Alloy `run` with no instance | the facts admit nothing, so every `check` holds vacuously | blocks (unless `expect 0`) |
| Apalache outcome other than `NoError` | a violation, a type error, or a run that ended without saying it passed | blocks |
| no result for a selected spec, or the `models` job failed | a step broke (a download, the map), so the spec was not checked | blocks |

Write each step as its own named operator (`Send(k) == ...`, `Deliver(m) == ...`) rather than inline in `Next`: the trace names the operator whose body made the step, so `Retry == \E k \in Keys : Send(k)` shows as `Send`, not `Retry`. A protocol that ends needs an explicit terminal step (`Done == ... /\ UNCHANGED vars`), or TLC reports the end as a deadlock.

**Model-to-code mapping.** A spec's `verify.yml` entry names the implementation it describes in `covers`:

```yaml
- glob: specs/IdempotentRetry.tla
  risk: high
  rungs: [tla]
  covers: [internal/queue/worker.go, internal/queue/dedup.go]
```

The workflow runs a spec when the spec, its `.cfg` or any covered file changes; a changed `.tla` with no `.cfg` (an `EXTENDS` or `INSTANCE` module) runs every spec. A `specs-dir` that does not exist blocks, and a changed `.tla` or `.als` outside it warns. When covered code changes and the spec does not, the comment asks the reviewer to confirm the model still matches. Keep specs under `specs/`, one protocol per module, with constants small enough for TLC to finish (two or three keys, three retries).

**Review checklist** (spec PRs and covered-code PRs):

- The invariant states the acceptance criterion in the issue, not a weaker property that happens to hold.
- Every action in the code has an action in the spec, including failure paths (drop, duplicate, reorder, crash and restart).
- The `.cfg` constants are large enough to reach the interesting interleavings (at least two clients or keys, at least two retries).
- Alloy: each `check` has a `run` that shows the facts admit an instance; scopes are stated.
- A covered-code change that adds a state, message or retry path changes the spec in the same PR.

**Jobs and results.** Two jobs, as §5.1: `models` holds `contents: read` only, runs TLC, Apalache and Alloy and uploads the artefact; `report` runs nothing from the PR, posts the brief (first line `<!-- verify-models -->`, edited in place) with the caller's `pull-requests: write`, and gates last on `gate.json`. Call it from `pull_request` or `push`, never `pull_request_target`. The `specs` input names the specs to check instead of the diff; a path that is not a `.tla`/`.als` file in the repository blocks. A listed spec with no result, or a result that does not parse, blocks; a `.tla` with no `.cfg` warns. `summary.json` carries `tool: models` and only `tla`, `apalache`, `alloy` and `strict`. Trace values and Alloy instances are escaped in the comment (`|->` stays inside its cell, a backtick in a path cannot close its code span). A trace longer than 40 states shows the first and the last 39; traces and instances that would take the comment past GitHub's limit are left out and stay in the artefact. A run for a commit that is no longer the PR head does not post.

| Input | Default | Meaning |
|---|---|---|
| `specs` | `''` | Comma- or space-separated `.tla`/`.als` paths to check instead of the diff |
| `specs-dir` | `specs/` | Where specs live; must exist |
| `map-path` | `verify.yml` | The map (`covers` selects specs whose code changed) |
| `tlc-workers` | `auto` | TLC `-workers` |
| `use-apalache` | `false` | Also run Apalache (needs `@type` annotations) |
| `timeout-minutes` | `30` | Job limit; allow specs x 8 min, x 2 with Apalache |
| `runs-on` | `blacksmith-2vcpu-ubuntu-2404` | x64 only (the Alloy release is linux-amd64) |
| `actions-ref` | required | Pin to the same SHA as the workflow (#282) |
| `artifact-name` | `verify-models` | Artefact prefix; give each call in one run its own |

Outputs: `tla` and `alloy` (0 held, 1 failed, empty when none ran) and `blocking` (the gate's blocking count).

### 5.7 Lean and Kani: `verify-lean.yml` (#131)

**Lean 4.** `lake build --wfail` on `project-dir`. `sorry` is a warning that `--wfail` turns into a failure, so an unfinished proof cannot merge. The composite installs elan v4.2.4 from its release, checked against a recorded SHA-256, then the toolchain named in `lean-toolchain`. When `lake-manifest.json` requires Mathlib it runs `lake exe cache get` first, so Mathlib is downloaded rather than built. The workflow caches `~/.elan`, `~/.cache/mathlib` and `.lake` on the toolchain and manifest. The `.olean` tree, the build log, `lean-toolchain` and `lake-manifest.json` are uploaded as design-assurance evidence for `retain-artifacts-days`, 400 by default, on push and other non-PR runs; a PR run keeps them 30 days, since the next push supersedes them. GitHub caps artifact retention per repository and organisation, so raise that cap or copy the evidence to the release. Pin Mathlib to a tag in `lakefile.toml` (`rev = "v4.35.0"`) and commit `lake-manifest.json`. Mathlib is built for the Lean module system: a file that does a plain `import Mathlib` gets a warning, and `--wfail` fails on it. Start such files with `module` and `public import Mathlib`, as the example does. The example in [`docs/examples/verify/lean/`](examples/verify/lean/) proves `tileX_mem`: every longitude in `[-180, 180)` maps to a column `0 ≤ x < 2 ^ z`. It also proves that moving east by one column width moves the column by exactly one.

**Kani.** The `kani` job runs only when a tracked `.rs` file contains `kani::proof`. It runs `cargo kani` in each crate holding one, using `kani-verifier` 0.68.0 installed with `cargo install --locked`, and a reachable panic, overflow or failed assertion within the harness bounds blocks. A crate where `cargo kani` runs no harness also blocks: plain `cargo kani` does not build `#[cfg(test)]` modules or `tests/`, so keep harnesses in a `#[cfg(kani)]` module. Every `#[kani::proof]` found in the source must have a verdict in the log; a harness that did not run blocks. Write harnesses with `kani::any()` inputs and `kani::assume` for the preconditions. Keep loops bounded, or set `#[kani::unwind(n)]`.

**Why shell, not the actions.** The plan names `leanprover/lean-action` and `model-checking/kani-github-action`. The org allowlist admits only listed third-party actions, and an unlisted one fails the whole calling run at startup. The composites do the same steps in shell (`lake exe cache get`, `lake build --wfail`; `cargo kani setup`, `cargo kani`). Switch only after both are allowlisted and added to [`approved-actions.md`](approved-actions.md).

**Statement review.** The kernel checks the proof; nobody checks the statement unless a reviewer does. A theorem that proves the wrong thing passes `--wfail`. For every theorem a PR adds or changes, the reviewer confirms:

- The theorem says what the acceptance criterion says: the same quantities, the same bounds, no extra hypotheses that make it trivially true (a `False` premise, a range that excludes the interesting inputs).
- Definitions in the statement (`tileX` here) are the ones the implementation uses, or are tied to it by a separate theorem or a property test.
- No `axiom`, `sorry` or `native_decide` in the dependency cone: run `#print axioms <theorem>` and expect only `propext`, `Classical.choice` and `Quot.sound`.

**AI proof generation.** Lean Copilot, LLM "vericoding" and similar tools may write proofs. They run under the security-agent controls of Step 26 (#101) and are listed in the agent inventory (#102). The checker is the gate, so a generated proof is as good as a hand-written one. The statement is not: a human writes or reviews every theorem statement, and generated changes to a statement go through statement review like any other.

**Documented, not automated.** Verus (proofs about executable Rust): `cargo verus verify` in the crate, with the toolchain from the Verus release. Aeneas (Rust translated to Lean, proven there): `charon` then `aeneas -backend lean`, and the generated Lean builds under this workflow. A reusable workflow follows when a project adopts one.

**Jobs and results.** Three jobs, as §5.1: `lean` and `kani` hold `contents: read` only, build and check the PR's code, and each uploads its section of the brief and its `gate.json`; `report` runs nothing from the PR or from `actions-ref`, joins the two sections into one comment (first line `<!-- verify-lean -->`, edited in place, not posted by a run whose commit is no longer the head) with the caller's `pull-requests: write`, and gates last. Call it from `pull_request` or `push`, never `pull_request_target`. A tool job that did not succeed, a Lean project or Kani crate with no result, and a result that does not parse all block. The report joins the two jobs' `summary.json` into one (`tool: lean`, only `lean`, `kani` and `strict`; a job that did not finish reports `failure` for its tool) and uploads it with the brief and `gate.json` as `<artifact-name>-<PR or run id>`. `gate: false` reports without failing the run: the comment and the outputs are the same, and a second call in one run with its own `artifact-name` gets its own comment (marker `<!-- verify-lean:<name> -->`). The Lean cache (`~/.elan`, the Mathlib cache, the project's `.lake`) is restored on every run and saved only from the default branch on a cache miss, keyed on `lean-toolchain` and `lake-manifest.json` only, so a PR's build never seeds another run and each Mathlib version is stored once. elan itself is always installed from the checksummed release, never taken from the cache. `kani-dir` limits the harness search (default the whole repository). Both jobs are x64 only (the elan release is x86_64). The `lean` and `kani` outputs are `success`, `failure` or empty, unlike the exit codes of `verify-dafny.yml` and `verify-models.yml`; gate on `blocking` (a count, `0` passes) to treat every `verify-*.yml` alike. The composites' inputs are part of the workflow's contract, so `actions-ref` is required: pin it to the workflow's SHA (#282). elan is checked against a recorded SHA-256; the Lean toolchain (elan), the Mathlib cache (`lake exe cache get`) and the Kani bundle (`cargo kani setup`) are fetched by pinned version over HTTPS and not checksummed here, which is accepted residual risk for jobs that already run the PR's code with a read-only token.

## 6. The map: `verify.yml`

Schema: [`policies/verification/verify.schema.json`](../policies/verification/verify.schema.json); example with all three languages and the cross-language tools: [`examples/verify.yml`](examples/verify.yml). One entry per path glob, matched as in `.gitignore`: `**/` spans zero or more directories, `*` stays inside one segment, a pattern without a slash matches at any depth, a leading `/` anchors at the repository root, and a pattern that matches a directory covers every file below it (`src/tiles/` and `src/tiles` both cover `src/tiles/quadkey.py`). `risk` (`high`, `medium`, `low`), `rungs` (lowest first), `tool` (inferred from the extension when absent), `targets` for Dafny compile targets, `covers` for the implementation globs a model stands for, `budget` overrides. `verify-map.yml` validates the file, resolves the changed files to their entries (the longest matching glob wins, ties go to the entry listed first; but a path matching the trusted high-risk globs (the caller's `high-risk-globs`, else the defaults) stays high whatever its entry says; the map's `high_risk_globs` add to that floor and an empty list no longer turns it off) or to the fallback, and writes `verify-map.json` for the other workflows: `version` (1), `fallback`, `high_risk_globs`, `files` (per changed file: `glob`, `risk`, `rungs`, `tool`, `mapped`), `mapped`, `bare_high_risk`, `table_rows`, `errors`, `warnings`, `by_tool` and `by_rung` (file lists keyed by tool and by rung), and `stale_models` (`{model, code}` per model whose covered code changed without it; `verify-models.yml` checks those specs). Here `bare_high_risk` is the list of high-risk paths with no rung; in `summary.json` the same name is an integer count of uncontracted high-risk functions. The upload keeps it as the `verify-map` artifact for `retention-days` (default 90, the Standard window in §7). A changed high-risk path with no rung is a warning at Baseline and fails with `strict-high-risk`; an implementation change under a model's `covers` without a change to the model is a warning.

## 7. `summary.json` and evidence

Each `verify-*.yml` emits the fields it owns from the brief's `summary.json` (others `null`, `tool` set) so a combined brief is rebuilt by taking the non-null value per field; the gate rules are in the schema's description. Evidence per plan tier:

| Tier | What is kept | For how long | Who asks for it |
|---|---|---|---|
| Baseline | `summary.json`, SARIF, crashers, the rolling comment | 30 days (the brief's value, the same window as the findings SLA for Medium in production, #81) | the PR reviewer |
| Standard | Baseline plus `verify-map.json`, Dafny and TLC logs, compiled Dafny targets, mutation reports | 90 days (the Low SLA window; one release cycle) | SOC 2 CC8.1 change management: the change, the review, the test evidence |
| Advanced | Standard plus Lean build logs and the proof sources at the merged commit, as a release artefact | 400 days (annual audit window, as the DSAR evidence, #122) | NIST SSDF PW.8 (verify code to identify vulnerabilities); DO-178C/DO-333 formal methods supplements where a client requires them: the proof, the tool version, the environment |

The merged commit plus the run's artefacts is the evidence; nothing is copied into a document by hand.

## 8. Mutation testing

Mutation scores say whether the properties would notice a wrong implementation. `mutmut` (#125), `gremlins` (#126) and Stryker (#127) run at Standard on mapped modules, advisory first; set `mutation-threshold` once the baseline is known (80 % on high-risk modules is the plan's figure). The test parent (#59) owns coverage and the unit test gates; mutation sits here because it measures the verification rungs, not the suite size.

## 9. PR template section

Add to `.github/PULL_REQUEST_TEMPLATE.md`; `verify-map.yml` with `require-table: true` (Standard) fails when mapped paths changed and the table is missing or empty. The check reads the PR body at run time, so add `edited` to the caller's trigger (`pull_request: types: [opened, synchronize, reopened, edited]`) to re-run it when the author fills the table in:

```markdown
## Verification

Each acceptance criterion cites the contract, property, model or proof that covers it.

| Acceptance criterion | Covered by | Where |
|---|---|---|
| <criterion> | contract / property / fuzz target / Dafny lemma / TLA+ invariant / Lean theorem | `path:line` |

Statement review (Lean theorems, Dafny lemmas, TLA+ invariants this PR adds or changes):

- [ ] Each statement says what its acceptance criterion says: same quantities and bounds, no hypothesis that makes it trivially true.
- [ ] Definitions in the statements are the ones the implementation uses, or are tied to it.
- [ ] `#print axioms` shows no `sorryAx` or project axiom (Lean); no `assume` or `{:axiom}` (Dafny).
```

## Consuming

```yaml
jobs:
  verify-map:
    permissions:
      contents: read
    uses: sparkgeo/github-actions/.github/workflows/verify-map.yml@<SHA>
    with:
      actions-ref: <SHA>      # same SHA as above
      # require-table: true   # Standard tier
      # strict-high-risk: true
      # retention-days: 90    # verify-map artifact
      # runs-on: ubuntu-latest  # default is a Blacksmith x64 runner
```
