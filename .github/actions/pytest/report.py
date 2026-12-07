#!/usr/bin/env python3
"""Turn pytest JUnit XML and coverage.py XML into a CI gate.

Inputs via env: JUNIT_XML, COVERAGE_XML, COVERAGE_THRESHOLD (percent; 0
disables), PYTEST_RC (pytest's exit code) and WORKDIR (the directory pytest
ran in, relative to the repository root). Writes tests-total / tests-failed / tests-skipped /
coverage-percent to GITHUB_OUTPUT, a table to GITHUB_STEP_SUMMARY, one
::error annotation per failed or errored test case, and exits 1 when any
test failed, pytest collected no tests or stopped early (exit code 2 to 5),
or coverage is below the threshold.

Stdlib only: this runs inside the project's Python, which may have nothing
else installed. Invoked with -I so the project tree cannot shadow imports.
"""
import os
import sys
import xml.etree.ElementTree as ET


def out(path_env, text):
    path = os.environ.get(path_env)
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text)


def esc(value):
    """Escape a workflow command message: test names and output come from
    the project under test."""
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def esc_prop(value):
    """Escape a workflow command property (file=, title=): also ':' and ','."""
    return esc(value).replace(":", "%3A").replace(",", "%2C")


def annotate(kind, title, message, file=None, line=None):
    # The message is collapsed to one line and truncated to keep the
    # annotation readable in the PR view.
    message = " ".join(str(message).split())[:300]
    props = [f"file={esc_prop(file)}", f"line={line}"] if file else []
    props.append(f"title={esc_prop(title)}")
    print(f"::{kind} {','.join(props)}::{esc(message)}")


# pytest exit codes other than 0 (passed) and 1 (tests failed).
PYTEST_EXIT = {
    2: "pytest was interrupted (collection error or KeyboardInterrupt)",
    3: "pytest hit an internal error",
    4: "pytest was given bad arguments (check extra-args)",
    5: "pytest collected no tests",
}


def main() -> int:
    junit_path = os.environ["JUNIT_XML"]
    cov_path = os.environ.get("COVERAGE_XML", "")
    threshold = float(os.environ.get("COVERAGE_THRESHOLD", "0") or 0)
    pytest_rc = int(os.environ.get("PYTEST_RC", "0") or 0)
    workdir = os.environ.get("WORKDIR", ".") or "."

    try:
        root = ET.parse(junit_path).getroot()
    except (OSError, ET.ParseError) as exc:
        reason = PYTEST_EXIT.get(pytest_rc, f"pytest exited {pytest_rc}")
        annotate("error", "pytest", f"cannot read JUnit XML {junit_path} ({reason}): {exc}")
        return 1

    total = failed = skipped = 0
    for case in root.iter("testcase"):
        total += 1
        name = f"{case.get('classname', '')}::{case.get('name', '')}"
        bad = case.find("failure")
        if bad is None:
            bad = case.find("error")
        if bad is not None:
            failed += 1
            file = case.get("file")
            if file:  # relative to where pytest ran; annotations want the repo root
                file = os.path.normpath(os.path.join(workdir, file))
            # pytest's xunit1 `line` is zero-based.
            line = int(case.get("line", "0") or 0) + 1
            annotate("error", f"pytest {name}", bad.get("message") or (bad.text or "").strip() or "failed", file, line)
        elif case.find("skipped") is not None:
            skipped += 1

    coverage = None
    if cov_path:
        try:
            rate = ET.parse(cov_path).getroot().get("line-rate")
            coverage = float(rate) * 100
        except (OSError, ET.ParseError, TypeError, ValueError) as exc:
            annotate("error", "coverage", f"cannot read coverage XML {cov_path}: {exc}")

    # Shown rounded down, so 79.96% never reads as a pass at 80%.
    cov_shown = None if coverage is None else int(coverage * 10) / 10
    cov_text = f"{cov_shown}%" if coverage is not None else "n/a"
    rc = 0
    if pytest_rc in PYTEST_EXIT:
        annotate("error", "pytest", f"{PYTEST_EXIT[pytest_rc]} (exit code {pytest_rc})")
        rc = 1
    if failed:
        annotate("error", "pytest", f"{failed} of {total} tests failed")
        rc = 1
    if threshold > 0:
        if coverage is None:
            annotate("error", "coverage", f"no coverage data, so the {threshold:g}% threshold cannot pass")
            rc = 1
        elif coverage < threshold:
            annotate("error", "coverage", f"line coverage {cov_text} is below the {threshold:g}% threshold")
            rc = 1

    out("GITHUB_STEP_SUMMARY", "\n".join([
        "## pytest", "",
        "| Tests | Failed | Skipped | Line coverage | Threshold |",
        "|---|---|---|---|---|",
        f"| {total} | {failed} | {skipped} | {cov_text} | {threshold:g}% |", "", "",
    ]))
    out("GITHUB_OUTPUT", "".join([
        f"tests-total={total}\n", f"tests-failed={failed}\n", f"tests-skipped={skipped}\n",
        f"coverage-percent={'' if coverage is None else cov_shown}\n",
    ]))
    print(f"pytest: {total} tests, {failed} failed, {skipped} skipped; coverage {cov_text} (threshold {threshold:g}%)")
    return rc


if __name__ == "__main__":
    sys.exit(main())
