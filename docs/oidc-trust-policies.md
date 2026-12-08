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

`tofu plan` needs to read every resource it manages and the state backend, and nothing more. One role per account. A `pull_request` run presents the subject `repo:ORG/REPO:pull_request` (no branch), so the trust policy matches that subject exactly:

```json
"Condition": {
  "StringEquals": {
    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
    "token.actions.githubusercontent.com:sub": "repo:ORG/REPO:pull_request"
  }
}
```

Every same-repo pull request can assume this role, and `tofu plan` runs the pull request's own modules and providers with it. Keep it read-only and deny data-plane reads, so PR code can list resources but not read their contents. Permissions:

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
