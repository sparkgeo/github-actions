# verify-python example

A contracted module (`tiles/quadkey.py`) with Hypothesis properties
(`tests/test_quadkey_properties.py`), used by `tests/verify-python/run.sh`
and the `verify-python` jobs in `ci.yml`. See
[`docs/verification.md`](../../../verification.md) §5.1.

Run the rungs locally from this directory:

```sh
python3 -m venv .venv
.venv/bin/pip install -r ../../../../.github/actions/verify-python/requirements.txt
.venv/bin/pip install -c ../../../../.github/actions/verify-python/requirements.txt -e ".[dev]"
.venv/bin/mypy --strict tiles
.venv/bin/pytest -q -m property
PYTHONPATH=. .venv/bin/crosshair check --analysis_kind=PEP316,icontract --report_all \
  --per_path_timeout 3 --per_condition_timeout 45 tiles/quadkey.py
.venv/bin/mutmut run 'tiles.quadkey.x_child*' && .venv/bin/mutmut results
```

Expected: mypy clean; 3 properties pass; CrossHair reports `child`'s
postconditions as "Confirmed over all paths" and `encode`/`decode` as "Not
confirmed" (tier baseline passes with a warning; tier standard blocks,
because `tiles/` is a high-risk path); mutmut kills all but one of
`child`'s mutants.
