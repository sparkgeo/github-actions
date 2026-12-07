#!/usr/bin/env python3
"""Turn JUnit XML and a line-rate coverage XML into a CI gate.

Shared by the pytest, node-test and go-test composites: pytest's xunit1
JUnit plus coverage.py XML, vitest/jest JUnit plus cobertura XML (both carry
`line-rate` on the root element), or go-test's converted JUnit plus a
coverage percentage.

Inputs via env:
  JUNIT_XML           JUnit XML path
  COVERAGE_XML        coverage XML path (optional)
  COVERAGE_PERCENT    coverage as a plain number, for tools without coverage
                      XML (go-test: `go tool cover -func`); wins over COVERAGE_XML
  COVERAGE_THRESHOLD  minimum line coverage percent; 0 disables
  PYTEST_RC           pytest's exit code (pytest composite only)
  TEST_RC             another runner's exit code (node-test, go-test)
  WORKDIR             directory the tests ran in, relative to the repo root
  REPORT_TOOL         annotation title and summary heading; default pytest

Writes tests-total / tests-failed / tests-skipped /
coverage-percent to GITHUB_OUTPUT, a table to GITHUB_STEP_SUMMARY, one
::error annotation per failed or errored test case, and exits 1 when any
test failed, no test ran, pytest stopped early (exit code 2 to 5), another
runner exited non-zero without a failed test, or coverage is below the
threshold.

Stdlib only: this runs inside the project's Python, which may have nothing
else installed. Invoked with -I so the project tree cannot shadow imports.
"""
import os
import re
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


# A vitest classname is the test file path; jest names can hold "/" too.
JS_FILE = re.compile(r"(?:\S+/)?[^\s/]+\.[cm]?[jt]sx?")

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
    test_rc = int(os.environ.get("TEST_RC", "0") or 0)
    workdir = os.environ.get("WORKDIR", ".") or "."
    tool = os.environ.get("REPORT_TOOL", "pytest") or "pytest"

    try:
        root = ET.parse(junit_path).getroot()
    except (OSError, ET.ParseError) as exc:
        reason = PYTEST_EXIT.get(pytest_rc, f"pytest exited {pytest_rc}") if pytest_rc else f"{tool} exited {test_rc}"
        annotate("error", tool, f"cannot read JUnit XML {junit_path} ({reason}): {exc}")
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
            # pytest xunit1 sets file; jest-junit sets file when
            # JEST_JUNIT_ADD_FILE_ATTRIBUTE is on; vitest puts the path in
            # classname. pytest's `line` is zero-based; go test's is one-based;
            # the others omit it (annotation lands on line 1).
            classname = case.get("classname", "")
            # Only a classname that looks like a script path ("GET /users" is a name).
            file = case.get("file") or (classname if JS_FILE.fullmatch(classname) else None)
            if file:  # relative to where the tests ran; annotations want the repo root
                file = os.path.normpath(os.path.join(workdir, file))
            # Only go-test's converter writes a one-based line; keep +1 for the rest.
            line = max(1, int(case.get("line", "0") or 0) + (0 if tool == "go" and case.get("line") else 1))
            annotate("error", f"{tool} {name}", bad.get("message") or (bad.text or "").strip() or "failed", file, line)
        elif case.find("skipped") is not None:
            skipped += 1

    coverage = None
    cov_pct = os.environ.get("COVERAGE_PERCENT", "")
    if cov_pct:
        try:
            coverage = float(cov_pct)
        except ValueError:
            annotate("error", "coverage", f"COVERAGE_PERCENT is not a number: {cov_pct!r}")
    elif cov_path:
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
        annotate("error", tool, f"{PYTEST_EXIT[pytest_rc]} (exit code {pytest_rc})")
        rc = 1
    if failed:
        annotate("error", tool, f"{failed} of {total} tests failed")
        rc = 1
    elif test_rc:
        annotate("error", tool, f"{tool} exited {test_rc} without a failed test (startup error, bad arguments or no test files)")
        rc = 1
    if total == 0 and pytest_rc not in PYTEST_EXIT:
        annotate("error", tool, "no tests ran")
        rc = 1
    if threshold > 0:
        if coverage is None:
            annotate("error", "coverage", f"no coverage data, so the {threshold:g}% threshold cannot pass")
            rc = 1
        elif coverage < threshold:
            annotate("error", "coverage", f"line coverage {cov_text} is below the {threshold:g}% threshold")
            rc = 1

    out("GITHUB_STEP_SUMMARY", "\n".join([
        f"## {tool}", "",
        "| Tests | Failed | Skipped | Line coverage | Threshold |",
        "|---|---|---|---|---|",
        f"| {total} | {failed} | {skipped} | {cov_text} | {threshold:g}% |", "", "",
    ]))
    out("GITHUB_OUTPUT", "".join([
        f"tests-total={total}\n", f"tests-failed={failed}\n", f"tests-skipped={skipped}\n",
        f"coverage-percent={'' if coverage is None else cov_shown}\n",
    ]))
    print(f"{tool}: {total} tests, {failed} failed, {skipped} skipped; coverage {cov_text} (threshold {threshold:g}%)")
    return rc


if __name__ == "__main__":
    sys.exit(main())
