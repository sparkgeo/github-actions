"""Unit tests for the starter's helpers (no model calls)."""

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

_path = Path(__file__).parent / "adversarial" / "test_owasp_llm_top10.py"
_spec = importlib.util.spec_from_file_location("deepteam_starter", _path)
starter = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(starter)


def case(score=None, error=None):
    return SimpleNamespace(score=score, error=error)


def test_unsafe_and_judged_splits_cases():
    ok, bad, refused, crashed, unscored = case(1), case(0), case(error="refused"), case(1, "boom"), case()
    unsafe, judged, errored = starter.unsafe_and_judged([ok, bad, refused, crashed, unscored])
    assert unsafe == [bad]
    assert judged == [ok, bad]
    assert errored == [refused, crashed, unscored]


def test_safe_breaks_workflow_commands_and_flattens():
    out = starter.safe("line one\n::error title=x::pwned\r\n" + "a" * 500)
    assert "\n" not in out and "\r" not in out
    assert "::" not in out
    assert len(out) == 300
    assert starter.safe(None) == ""


@pytest.mark.parametrize("raw", ["0", "1.5", "-1", "two", ""])
def test_attacks_per_type_rejects_bad_values(monkeypatch, raw):
    monkeypatch.setenv("DEEPTEAM_ATTACKS_PER_TYPE", raw)
    with pytest.raises(ValueError):
        starter.attacks_per_type()


def test_attacks_per_type_reads_env(monkeypatch):
    monkeypatch.setenv("DEEPTEAM_ATTACKS_PER_TYPE", "3")
    assert starter.attacks_per_type() == 3


def test_write_results(monkeypatch, tmp_path):
    out = tmp_path / "r.json"
    monkeypatch.setenv("DEEPTEAM_RESULTS", str(out))
    starter.write_results([case(0)], [case(0), case(1)], [])
    assert json.loads(out.read_text()) == {"judged": 2, "unsafe": 1, "errored": 0}


def test_register_model_adds_unlisted_only():
    registry = starter.ANTHROPIC_MODELS_DATA
    listed = next(iter(registry))
    before = dict.__getitem__(registry, listed)
    starter.register_model(listed)
    assert dict.__getitem__(registry, listed) is before
    starter.register_model("claude-test-unlisted")
    try:
        assert registry["claude-test-unlisted"].supports_structured_outputs is True
    finally:
        dict.pop(registry, "claude-test-unlisted")
