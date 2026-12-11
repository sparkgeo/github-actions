# LLM diff review rules

Read by `sast-llm-review.yml` (#181) from the base commit of each pull request, so a PR cannot change the rules it is reviewed by. Copy this file to `.github/llm-review.md` in a repository that calls the workflow, and edit the project section.

## What counts as a finding

- A defect in a line the pull request adds or changes, in one of these areas: authorization and authentication, injection, secrets in code, cryptography, deserialization, server-side request forgery, exposure of sensitive data.
- A traced path: name the input it starts from (a request field, a file, an environment value) and the sink it reaches. Without one, the finding is informational.

## What does not count

- Style, naming, performance, test coverage, missing documentation.
- Code the pull request does not change, unless a changed line makes it reachable.
- Defects a deterministic scanner in this repository already reports (CodeQL, semgrep, zizmor, actionlint).
- Generic advice ("validate all input", "consider rate limiting") with no line it applies to.
- Test fixtures and examples that are deliberately unsafe.

## Project context

This repository holds reusable GitHub Actions workflows and composite actions. Untrusted inputs are pull request content (titles, bodies, branch names, changed files), workflow inputs from callers, and data fetched from APIs. Sinks that matter: `run:` lines (a `${{ }}` expression in a script is injection), `GITHUB_ENV` and `GITHUB_OUTPUT` writes, `gh api` calls with a write token, and credentials passed to steps that do not need them. Scripts under `tests/` and `docs/examples/` may be deliberately unsafe.
