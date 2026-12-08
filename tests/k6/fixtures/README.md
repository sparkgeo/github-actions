# k6 fixtures

- `summary-pass.json`, `summary-fail.json`: `--summary-export` files recorded
  from `smoke.js` against a local static server
  (`k6 run --vus 2 --duration 3s --summary-export <file> smoke.js`, with
  `--env P95_MS=0.001` for the failing one). The export format was checked
  unchanged on k6 2.4.0.
- `summary-partial.json`: hand-written; no `p(99)`, a 25 % failure rate and a
  failed check, to reach the branches the recorded files do not.
- `smoke.js`: the composite's own CI run. `refused.js`: the load-test.yml
  dogfood job (one request to a closed port).
