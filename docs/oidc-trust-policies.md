# OIDC Trust Policies

GitHub Actions supports OIDC federation: workflows exchange a GitHub-signed identity token for a short-lived cloud credential. No static key is stored as a secret.

## Why OIDC over static credentials

| | Static key | OIDC |
|---|---|---|
| Expiry | Never (until manual rotation) | 1 hour max |
| Leak blast radius | Exploitable until rotated | Useless after job ends |
| Rotation burden | Manual | None |
| Audit trail | Secret name only | Full OIDC claims (repo, branch, run ID, actor) |

## AWS

### Composite action

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: actions/checkout@<SHA>
        with:
          persist-credentials: false
      - uses: sparkgeo/github-actions/.github/actions/aws-oidc-auth@<SHA>
        with:
          role-arn: ${{ vars.AWS_DEPLOY_ROLE_ARN }}
          aws-region: ca-central-1
      # AWS credentials are now available in the environment
      - run: aws sts get-caller-identity
```

The action enforces `role-session-name: {repo-name}-{run_id}`, making every CloudTrail event traceable to a specific run.

### IAM trust policy

Bind to a specific repo and branch — never the whole org:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::ACCOUNT_ID:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:sparkgeo/REPO_NAME:ref:refs/heads/main"
        }
      }
    }
  ]
}
```

**Scope conditions — from most to least restrictive:**

| Condition on `sub` | Allows |
|---|---|
| `repo:sparkgeo/app:ref:refs/heads/main` | Main branch only |
| `repo:sparkgeo/app:environment:production` | Any branch deploying to `production` environment |
| `repo:sparkgeo/app:ref:refs/heads/*` | Any branch (never use for production roles) |
| `repo:sparkgeo/*` | Any repo in org — avoid |

### Required AWS setup (one-time per account)

1. Create the OIDC provider in IAM:
   ```bash
   aws iam create-open-id-connect-provider \
     --url https://token.actions.githubusercontent.com \
     --client-id-list sts.amazonaws.com \
     --thumbprint-list 6938fd4d98bab03faadb97b34396831e3780aea1 1c58a3a8518e8759bf075b76b750d4f2df264fcd
   ```
   > **Thumbprints:** Since mid-2023 AWS validates the GitHub OIDC endpoint
   > against its own trusted CA store and **ignores** the thumbprint for
   > `token.actions.githubusercontent.com`, so rotation of GitHub's intermediate
   > certs no longer breaks federation. The value is still required at creation.
   > Both of GitHub's published thumbprints (rooted in DigiCert) are listed above
   > for completeness — supplying both survives a primary→secondary cert rotation
   > on any tooling that does still verify them.
2. Create the IAM role with the trust policy above.
3. Attach only the permissions the role needs (least privilege).
4. Store the role ARN as a repo/environment variable (not a secret — ARNs are not sensitive):
   ```
   AWS_DEPLOY_ROLE_ARN = arn:aws:iam::123456789012:role/sparkgeo-app-deploy
   ```

### Plan role (read-only, for cost-diff-tofu.yml)

`tofu plan` needs to read every resource it manages and the state backend, and nothing more. One role per account.

`tofu plan` runs the pull request's own modules, providers and external data sources with this role, and the role can read the state. State holds every secret a stack ever wrote (database passwords, generated keys, provider outputs), so a role that any pull request can assume hands those secrets to anyone who can push a branch. "Read-only" and the data-plane deny below do not help: the state bucket is exempt from the deny because the plan needs it. Do not let unreviewed pull-request code assume a state-reading role.

Gate the role behind a GitHub environment with required reviewers. Create the environment (for example `cost-plan`) in the repository, add required reviewers, and pass it as the `environment` input of `cost-diff-tofu.yml`. The job then waits for a maintainer to approve each run after reading the diff, and its token presents the subject `repo:ORG/REPO:environment:cost-plan`. Turn on *Prevent self-review*, so the author of a pull request cannot approve its own run. Trust only that subject:

```json
"Condition": {
  "StringEquals": {
    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
    "token.actions.githubusercontent.com:sub": "repo:ORG/REPO:environment:cost-plan"
  }
}
```

Do not trust `repo:ORG/REPO:pull_request`: every same-repo pull request presents it, with no approval. If every pull request must get a cost diff without approval, point the plan at a separately provisioned, sanitized copy of the state that holds no secrets, and scope the role's `ReadState` statement to that copy, never to the real state bucket. Do the same where the GitHub plan offers no environment reviewers for private repositories. Keep the role read-only either way, and deny data-plane reads, so approved PR code can list resources but not read their contents. Permissions:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadState",
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:ListBucket"],
      "Resource": ["arn:aws:s3:::STATE_BUCKET", "arn:aws:s3:::STATE_BUCKET/*"]
    },
    {
      "Sid": "ReadLockTable",
      "Effect": "Allow",
      "Action": ["dynamodb:GetItem", "dynamodb:DescribeTable"],
      "Resource": "arn:aws:dynamodb:REGION:ACCOUNT_ID:table/LOCK_TABLE"
    },
    {
      "Sid": "DenyDataPlaneReads",
      "Effect": "Deny",
      "Action": [
        "s3:GetObject", "s3:GetObjectVersion",
        "secretsmanager:GetSecretValue",
        "ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath",
        "kms:Decrypt",
        "dynamodb:Query", "dynamodb:Scan", "dynamodb:BatchGetItem",
        "lambda:GetFunction",
        "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"
      ],
      "NotResource": ["arn:aws:s3:::STATE_BUCKET/*", "arn:aws:dynamodb:REGION:ACCOUNT_ID:table/LOCK_TABLE"]
    }
  ]
}
```

Attach the AWS managed `ReadOnlyAccess` policy alongside it for the provider's `Describe*`, `Get*` and `List*` calls; the explicit deny wins over it. A stack whose plan reads a secret or parameter value through a data source fails to plan under this role: pass the value another way, or allow that one ARN. If the state is encrypted with a customer-managed KMS key, add that key's ARN to `NotResource`. The workflows plan with `-lock=false`, so the role never needs `dynamodb:PutItem`; with S3 native locking (`use_lockfile = true`) the lock-table statement is not needed at all.

### Audit role (read-only, for cspm-scan.yml)

`cspm-scan.yml` (issue #78) runs prowler with one role per account. Scope the standard trust policy above to the private repository that runs the schedule, and to its default branch: `repo:sparkgeo/PRIVATE_REPO:ref:refs/heads/main`. Scheduled runs use that branch. Do not widen the trust to `pull_request` or other branches.

That trust admits any workflow on the default branch, not only the scan. Keep the private repository for scans, and protect its default branch: required review, no direct pushes. For a tighter binding, [customise the repository's OIDC subject claim](https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/about-security-hardening-with-openid-connect#customizing-the-subject-claims-for-an-organization-or-repository) to include `job_workflow_ref` and trust that value. The trust then names the `cspm-scan.yml` ref, so it changes with every `actions-ref` bump.

`cspm-scan.yml` fetches credentials twice, once per prowler run, for `role-duration-seconds` (default 3600) each. A run that outlasts them fails as incomplete. Raise the role's maximum session duration with the input when a run needs longer.

Attach the AWS managed `SecurityAudit` and `ViewOnlyAccess` (`arn:aws:iam::aws:policy/job-function/ViewOnlyAccess`) policies. Add prowler's additions policy from the pinned release, [`permissions/prowler-additions-policy.json` at 5.53.0](https://github.com/prowler-cloud/prowler/blob/5.53.0/permissions/prowler-additions-policy.json), for the reads those two lack. Re-check it when the image in the `prowler` composite is bumped. Then add this deny:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyWritesAndDataPlaneReads",
      "Effect": "Deny",
      "Action": [
        "securityhub:BatchImportFindings",
        "lambda:GetFunction", "lambda:GetLayerVersion",
        "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
        "logs:FilterLogEvents", "logs:GetLogEvents",
        "s3:GetObject", "s3:GetObjectVersion",
        "secretsmanager:GetSecretValue",
        "ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath",
        "kms:Decrypt",
        "dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan", "dynamodb:BatchGetItem"
      ],
      "Resource": "*"
    }
  ]
}
```

`securityhub:BatchImportFindings` is the additions policy's only write: the workflow does not send findings to Security Hub. The rest are data-plane reads. The additions policy grants some of them so that prowler can look for secrets in Lambda code, container images and log events. Denying them keeps the role from reading code (functions and layers), images, logs or data. prowler then reports those few secret checks as errors, not findings. Lift the deny for one action only when the account owner accepts that the audit role, and anyone who can run the private repository's default branch, can read that content. Some metadata reads still return secrets that a team stored in configuration: Lambda environment variables (`lambda:ListFunctions`, `lambda:GetFunctionConfiguration`), ECS task definitions (`ecs:DescribeTaskDefinition`), CodeBuild project environments (`codebuild:BatchGetProjects`), EC2 user data (`ec2:DescribeInstanceAttribute`), CloudFormation templates (`cloudformation:GetTemplate`), SSM documents (`ssm:GetDocument`) and Glue connections (`glue:GetConnections`). prowler's secret checks read exactly these, and a secret found there is the finding, so they stay allowed. Treat the role's sessions as able to see those values: they reach only the runner and are not written to the reports, which hold the check result, not the secret. Remove an action from your copy of the policies if the account owner prefers to lose that check.

### Asset drift role (read-only)

[`docs/examples/asset-drift.yml`](examples/asset-drift.yml) (issue #117) assumes one role per account to read every tagged resource through the Resource Groups Tagging API. The role needs no write permission of any kind; attach this policy and the standard trust policy above, scoped to the private repository that runs the drift schedule and to its default branch (scheduled runs use it; do not widen the trust to `pull_request` or other branches):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadTaggedResources",
      "Effect": "Allow",
      "Action": ["tag:GetResources", "tag:GetTagKeys", "tag:GetTagValues"],
      "Resource": "*"
    }
  ]
}
```

`sts:GetCallerIdentity` needs no permission. `tag:GetResources` returns ARNs and tags only; the role cannot describe, list or modify the resources themselves. If a later query needs resource details (for example `aws_s3_bucket` for encryption state), add the matching `Describe*`/`Get*`/`List*` actions one at a time and record them here.

## GCP

### Composite action

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: actions/checkout@<SHA>
        with:
          persist-credentials: false
      - uses: sparkgeo/github-actions/.github/actions/gcp-oidc-auth@<SHA>
        with:
          workload-identity-provider: ${{ vars.GCP_WIF_PROVIDER }}
          service-account: ${{ vars.GCP_DEPLOY_SERVICE_ACCOUNT }}
      # gcloud and the Google Cloud SDKs now use the short-lived credentials
      - run: gcloud auth list
```

The action wraps `google-github-actions/auth` and impersonates the service account. Every token exchange and every `GenerateAccessToken` call is logged with the federated principal: `google.subject`, the job's `sub` claim (repo plus branch or environment). That ties each call to a repo and ref, and the timestamp narrows it to a run. The action also sets `X-Goog-Request-Reason` to `{owner/repo}-{run_id}`, but only on its own STS exchange. Its impersonation call and the later calls that gcloud and the SDKs make from the credentials file carry no reason. These are Data Access audit logs and are off by default (setup step 5).

The action writes a `gha-creds-*.json` file into the workspace and deletes it when the job ends. Run `actions/checkout` before it, so checkout does not delete the file. Do not upload the workspace as an artifact. Do not use it as a Docker build context unless `.dockerignore` excludes `gha-creds-*.json`. The file holds no key, but it holds the job's OIDC request token. Until the job ends, anyone who reads it can request GitHub OIDC tokens for any audience, so for any cloud that trusts this repo, and exchange them for GCP tokens. A GCP token minted that way stays valid for up to an hour after the job ends.

### Workload Identity pool and provider

One pool and provider per project that CI deploys to. The provider's attribute condition admits only tokens from the sparkgeo organisation. It uses the organisation's numeric ID (`6663903`), which does not change if the organisation is renamed. A name could later be registered by someone else. The service account binding then names the repo and the branch or environment. Bindings on the `sub` claim use the repository name. A renamed repository loses access, and a new repository given the old name gains it; only org admins can create one. Bind on `attribute.repository_id` (the numeric ID) when that matters.

```hcl
resource "google_iam_workload_identity_pool" "github" {
  project                   = var.project_id
  workload_identity_pool_id = "github"
  display_name              = "GitHub Actions"
}

resource "google_iam_workload_identity_pool_provider" "github" {
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  display_name                       = "GitHub Actions"

  attribute_mapping = {
    "google.subject"          = "assertion.sub"
    "attribute.repository"    = "assertion.repository"
    "attribute.repository_id" = "assertion.repository_id"
  }
  # sparkgeo only. Never leave this out: without it any GitHub repository can
  # exchange a token with this pool.
  attribute_condition = "assertion.repository_owner_id == '6663903'"

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "google_service_account" "deploy" {
  project      = var.project_id
  account_id   = "gh-deploy-APP" # 6 to 30 characters: [a-z0-9-], starting with a letter
  display_name = "GitHub Actions deploy for sparkgeo/REPO_NAME"
}

# Only the main branch of one repository may impersonate the service account.
resource "google_service_account_iam_member" "deploy_wif" {
  service_account_id = google_service_account.deploy.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principal://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/subject/repo:sparkgeo/REPO_NAME:ref:refs/heads/main"
}

output "gcp_wif_provider" {
  value = google_iam_workload_identity_pool_provider.github.name
}
```

**Scope of the binding's `member`, from most to least restrictive:**

| `member` | Allows |
|---|---|
| `principal://iam.googleapis.com/<POOL>/subject/repo:sparkgeo/app:ref:refs/heads/main` | Main branch only |
| `principal://iam.googleapis.com/<POOL>/subject/repo:sparkgeo/app:environment:production` | Any job that names the `production` environment. Only as safe as the environment's protection rules: set deployment branches to `main` and add required reviewers ([below](#github-environments-and-environment-scoped-secrets)) |
| `principalSet://iam.googleapis.com/<POOL>/attribute.repository_id/<REPO_ID>` | Any branch, pull request or environment of the repo (never use for production service accounts) |
| `principalSet://iam.googleapis.com/<POOL>/*` | Any sparkgeo repo admitted by the provider — avoid |

`<POOL>` is the pool's full name, `projects/<PROJECT_NUMBER>/locations/global/workloadIdentityPools/github`. `<REPO_ID>` comes from `gh api repos/sparkgeo/app --jq .id`. A job with `environment:` set presents the environment subject, not the branch one, so a `ref:refs/heads/main` binding does not admit it. Bind the subject the job actually presents. `google.subject` cannot be longer than 127 characters. A job whose `sub` claim is longer fails at the token exchange. If a repository or environment name is that long, map `google.subject` to a shorter claim and bind on it.

### Required GCP setup (one-time per project)

1. Enable the `iam.googleapis.com`, `iamcredentials.googleapis.com` and `sts.googleapis.com` APIs.
2. Apply the Terraform above.
3. Grant the service account only the roles the job needs (least privilege).
4. Store the provider name and the service account email as repo or environment **variables** (not secrets; neither is sensitive):
   ```
   GCP_WIF_PROVIDER           = projects/123456789/locations/global/workloadIdentityPools/github/providers/github
   GCP_DEPLOY_SERVICE_ACCOUNT = gh-deploy-app@my-project.iam.gserviceaccount.com
   ```
5. Enable Data Access audit logs: **Admin Read** for the Security Token Service API (`sts.googleapis.com`) and the IAM API (`iam.googleapis.com`), which logs the token exchange; **Data Read** for the IAM API, which logs `GenerateAccessToken` (the IAM Service Account Credentials API is logged through it).

### Service account key inventory

Every GCP service account JSON key stored as a GitHub secret is replaced by the composite above. An org admin builds the inventory. Record it, with a removal date for each key, in the private security tracker, never in this public repository. List the secret names that look like GCP keys (org, repo, environment and Dependabot secrets, archived repos included):

```bash
GCP='.secrets[].name | select(test("gcp|google|gcloud|gke|sa_key"; "i"))'
for kind in actions dependabot; do
  gh api --paginate "orgs/sparkgeo/${kind}/secrets" --jq "${GCP}" | sed "s|^|org ${kind} |"
done
gh repo list sparkgeo -L 1000 --json name --jq '.[].name' | while read -r r; do
  for kind in actions dependabot; do
    gh api --paginate "repos/sparkgeo/${r}/${kind}/secrets" --jq "${GCP}" < /dev/null | sed "s|^|${r} ${kind} |"
  done
  gh api --paginate "repos/sparkgeo/${r}/environments" --jq '.environments[].name' < /dev/null | while read -r e; do
    enc="$(jq -rn --arg e "${e}" '$e | @uri')"
    gh api --paginate "repos/sparkgeo/${r}/environments/${enc}/secrets" --jq "${GCP}" < /dev/null | sed "s|^|${r} env:${e} |"
  done
done
```

Archived repositories run no workflows, but their secrets stay stored: remove them too, or delete the key in GCP.

A key can be stored under a name the pattern misses. Check the GCP side too: user-managed keys per project and service account.

```bash
gcloud projects list --format='value(projectId)' | while read -r p; do
  gcloud iam service-accounts list --project "${p}" --format='value(email)' < /dev/null | while read -r sa; do
    gcloud iam service-accounts keys list --iam-account "${sa}" --managed-by user \
      --format='value(name.basename(), validAfterTime)' < /dev/null | sed "s|^|${p} ${sa} |"
  done
done
```

Once a project has no user-managed keys left, set the `iam.disableServiceAccountKeyCreation` organisation policy constraint on it, so no new key can be created.

## GitHub environments and environment-scoped secrets

For production deployments, gate the job on a GitHub environment with protection rules:

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: production          # requires approver review before job runs
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: sparkgeo/github-actions/.github/actions/aws-oidc-auth@<SHA>
        with:
          role-arn: ${{ vars.AWS_DEPLOY_ROLE_ARN }}  # environment-scoped variable
          aws-region: ca-central-1
```

Environment configuration (Settings → Environments → production):
- Required reviewers: `@sparkgeo/platform-team`
- Deployment branches: `main` only
- Environment variables: `AWS_DEPLOY_ROLE_ARN` (prod ARN, different from staging)

**Secret scoping rule:**
- Org secrets: non-sensitive shared config only (`AWS_ACCOUNT_ID`, `SONAR_HOST_URL`)
- Environment secrets: sensitive values scoped to their environment — staging jobs cannot access production credentials

## Migration checklist

Use this when onboarding a repo from static credentials to OIDC:

```
[ ] Identify static AWS keys stored as repo/org secrets
[ ] Create IAM role with trust policy scoped to the specific repo + branch/environment
[ ] Set up GitHub environment protection rules for production roles
[ ] Replace static key usage with aws-oidc-auth composite action
[ ] Remove the static key secret from GitHub
[ ] Disable/delete the IAM user the key belonged to
[ ] Verify CloudTrail shows sts:AssumeRoleWithWebIdentity events (not IAM user events)
```

For GCP:

```
[ ] Find the service account JSON keys stored as repo/org/environment secrets (see Service account key inventory)
[ ] Create the pool, provider and a service account binding scoped to the repo + branch/environment
[ ] Set up GitHub environment protection rules (main only, required reviewers) for an environment binding
[ ] Replace the key with the gcp-oidc-auth composite action
[ ] Remove the key secret from GitHub
[ ] Delete the key in GCP (gcloud iam service-accounts keys delete)
[ ] Verify the audit logs show the federated principal (repo and ref), not the key
```
