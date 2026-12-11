# Privacy review gate

SecOps plan Step 36 Standard (issue #121): "a privacy review gate in the S-SDLC for features touching personal or location data". `privacy-review-gate.yml` decides on every pull request whether privacy review is needed and, when it is, blocks the merge until it has happened.

## When review is needed

Any one of:

1. A path the PR adds, changes, deletes or renames (old and new name) matches `privacy-paths` (default: `ropa.yml`, `retention.yml`, `**/migrations/**`, `**/models/**`, `**/schemas/**`, `**/schema/**`, `**/*.sql`) or is a `.tf`, `.tofu`, `.json`, `.ts`, `.py`, `.yaml` or `.yml` file under 1 MB that names a store listed in `ropa.yml` (#119): the store id as a whole token (`aws_rds_cluster.app`, also for `stack:id` entries) or its Terraform `resource "aws_rds_cluster" "app"` block. Other languages are not scanned: add their paths to `privacy-paths`.
2. The privado data-flow report for the PR's head (the `privado-report` artefact from `pii-dataflow.yml`, #99, or `privado-report-<name>` with `privado-name`) lists a new data element, sink or third-party destination relative to the default branch. Call the gate after `pii-dataflow` in the same workflow (`needs:`, as below): only an artefact from the same run counts, so another workflow on the head cannot plant a clean report. With `use-privado-signal`, a missing report, or one without a baseline to diff against, triggers review: new data flows could not be ruled out.
3. The author filled in the PR body's `## Privacy impact` section (self-declaration; an empty section or `N/A` does not count).

## What the gate requires

- the label `privacy-review` on the PR;
- an approving review on the current head commit from a member of `privacy-owner` (default team `sparkgeo/privacy`), read through the API: a later "changes requested" revokes it, an approval of an earlier commit is stale;
- a PIA link in the PR body matching `pia-link-pattern` (default `docs/pia/`), the file produced from [`pia-template.md`](pia-template.md) (copy it into the consuming repository as `docs/pia/<activity>.md`). It must be a Markdown link to a `.md` file the PR adds or changes or the repository holds, or an http(s) URL (a tracker); a path in prose does not count. Text inside HTML comments does not count, so the template's placeholder is not a link.

The comment on the PR lists the trigger and what is missing; it updates in place. The check re-runs on pushes, label changes, body edits and reviews (the `types:` below), so adding the label or the link re-evaluates it. A PR that does not need review passes with a note.

## Reading the privacy owner team

The job's `GITHUB_TOKEN` cannot list organisation teams. Either pass a token with `members:read` on the org as the `reviewer-token` secret, or give the reviewer logins in `privacy-reviewers` (used only when the team cannot be read; it never adds logins to a team that could). Issue the secret as a GitHub App token or fine-grained PAT with only organisation Members: read: any same-repo contributor can read it from a `pull_request` workflow. With neither, a triggered PR fails and says so. The secret is used only for the team read; every other call uses the job's `GITHUB_TOKEN`. Secrets are not passed to workflows on fork PRs, so there only `privacy-reviewers` counts: list the reviewers there too if the repository takes fork PRs.

## Consuming

```yaml
# .github/workflows/privacy-review.yml
name: Privacy Review
on:
  pull_request:
    types: [opened, synchronize, reopened, labeled, unlabeled, edited]
  pull_request_review:        # re-evaluate when the reviewer approves or a review is dismissed
    types: [submitted, dismissed]
jobs:
  pii:                        # optional: the privado signal (#99)
    permissions:
      contents: read
      pull-requests: write
      actions: read
    uses: sparkgeo/github-actions/.github/workflows/pii-dataflow.yml@<SHA>
    with:
      actions-ref: <SHA>
  gate:
    needs: pii                # so the privado-report artefact exists
    if: ${{ !cancelled() }}   # still gate when the scan fails
    permissions:
      contents: read
      pull-requests: write    # the comment
      actions: read           # the privado-report artefact
    uses: sparkgeo/github-actions/.github/workflows/privacy-review-gate.yml@<SHA>
    with:
      actions-ref: <SHA>      # same SHA as above
      # privacy-reviewers: alice,bob
      # privado-name: api        # when pii-dataflow is called with name: api
      # privacy-paths: ropa.yml,retention.yml,**/migrations/**,services/api/models/**
    secrets:
      reviewer-token: ${{ secrets.PRIVACY_TEAM_READ_TOKEN }}   # optional
```

Every input with its default is in the `workflow_call` block of [`privacy-review-gate.yml`](../.github/workflows/privacy-review-gate.yml) and in the README row: `privacy-paths`, `ropa-path`, `retention-path`, `privacy-owner`, `privacy-reviewers`, `pia-link-pattern`, `pia-heading`, `label`, `use-privado-signal`, `privado-name`, `comment`, `runs-on`, `timeout-minutes`, `actions-ref`. Outputs: `triggered`, `complete` (both empty when the job was skipped).

Never run the gate from `pull_request_target`: the token must stay read-only on the repository.

## PR template section

Add to `.github/PULL_REQUEST_TEMPLATE.md`:

```markdown
## Privacy impact

<!-- Fill in when the change touches personal or location data; otherwise leave as is.
     What data, whose, why; where it is stored, logged, sent; retention. Link the PIA: [PIA](docs/pia/<activity>.md) -->
N/A
```

## CODEOWNERS

```text
/ropa.yml          @sparkgeo/privacy
/retention.yml     @sparkgeo/privacy
/.pii-allowlist.yml @sparkgeo/security
**/migrations/**   @sparkgeo/privacy
/docs/pia/         @sparkgeo/privacy
/.github/workflows/ @sparkgeo/security
```

CODEOWNERS makes the team a requested reviewer; the gate checks that the approval actually came from the team. The gate's own configuration lives in the caller workflow, which runs from the PR: an author could change its inputs or skip the job in the same PR, and a skipped required job counts as passing. Owning `/.github/workflows/` and turning on "require review from code owners" in the ruleset closes that; an organisation ruleset that requires the workflow from a pinned ref closes it too.

## Ruleset

At Standard tier (#84) add the check `gate / Privacy review` (`<caller job id> / Privacy review`) to the branch ruleset's required status checks for the default branch, with "dismiss stale pull request approvals when new commits are pushed" and "require approval of the most recent reviewable push" on (so a privacy reviewer who pushed the last commit cannot approve their own change), so the gate's on-head rule and the platform agree. At Baseline the workflow runs but is not required.

The job uses `cancel-in-progress`, so a review that arrives while a push run is still going cancels that run; the newer run then reports the check on the same head. If a cancelled run is ever the last one, re-run the job.
