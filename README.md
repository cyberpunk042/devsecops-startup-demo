# DevSecOps · Startup, run for real

This repository is the evidence that the **DevSecOps · Startup** example of [cyberpunk042/portfolio](https://github.com/cyberpunk042/portfolio) works end to end, on a real AWS account, by following its [tutorial](https://github.com/cyberpunk042/portfolio/blob/main/catalog/infrastructure/devsecops/startup/TUTORIAL.md) step by step.

It holds what the tutorial's §2 copies: the [pipeline](https://github.com/cyberpunk042/portfolio/tree/main/catalog/pipelines/devsecops/startup) (`.github/workflows/security.yml`, `scripts/osv-new-vulns.sh`, `.gitleaks.toml`, `.github/dependabot.yml`) and the [Terraform stack](https://github.com/cyberpunk042/portfolio/tree/main/catalog/infrastructure/devsecops/startup) (`.github/workflows/terraform.yml`, `infra/`). There is no application: the pipeline scans this repository itself.

| | |
|---|---|
| Run on | 2026-12-21 |
| Cloud | AWS, a new standalone account (`183603738914`), region `ca-central-1` |
| Identity used by hand | The account's IAM user `admin`, signed in with `aws login` (short-lived credentials), for the state bucket and the bootstrap only |
| GitHub | This public repository, on GitHub Free |
| Afterwards | The account is still running; after the last step it will be torn down, by tutorial §11, and this line updated. |

---

## 1. What ran, and what it showed

| Tutorial step | Result | Evidence |
|---|---|---|
| §2 Files | ✅ copied as the tutorial says | Commit `94093e7` |
| §4 Sign in | ❌ then ✅: `aws configure sso` cannot work in a standalone account (finding 2); `aws login` did | — |
| §5 State bucket | ✅ `tfstate-183603738914` | — |
| §6 Bootstrap, applied by hand | ✅ the state bucket imported, 25 resources created, 1 changed, 0 destroyed | Roles `terraform/terraform-plan` and `terraform/terraform-apply`; ruleset `main` requiring `security-gate` and `terraform-ok` |
| §7 `security` workflow | ✅ first try: Semgrep, Gitleaks, OSV-Scanner, Trivy, `security-gate` | [Run 50864679271](https://github.com/cyberpunk042/devsecops-startup-demo/actions/runs/50864679271) |
| §7 `terraform` workflow | ❌ then ✅: Trivy AWS-0163 on the trail bucket (finding 4) | [Failed: run 50864682684](https://github.com/cyberpunk042/devsecops-startup-demo/actions/runs/50864682684) · [Fix, pull request #1](https://github.com/cyberpunk042/devsecops-startup-demo/pull/1) |
| §7 First apply, on `main` | ❌ then ✅: 37 of 38 resources, then GuardDuty refused on the free account plan (finding 8); after the upgrade, the same job applied the last 7 | [Run 50875336196](https://github.com/cyberpunk042/devsecops-startup-demo/actions/runs/50875336196) (attempts 1 and 2) |
| §7 Checks | ✅ `IsLogging: true`; GuardDuty `ENABLED`, findings every 15 minutes, every plan as configured | Below |
| §8 Alert subscription | ✅ confirmed by email | Subscription ARN, no longer `PendingConfirmation` |
| §8 Sample finding to the inbox | ✅ severity 8.0, one EventBridge invocation, one SNS delivery, 0 failed; the email arrived | Below |
| Dependabot | ❌ then ✅: the `npm` placeholder failed (finding 9) | [Pull request #2](https://github.com/cyberpunk042/devsecops-startup-demo/pull/2); afterwards the `terraform` and `github_actions` jobs both succeeded |
| GuardDuty plans the stack did not name | ✅ AI Protection on, AI Analyst off (finding 10) | [Pull request #3](https://github.com/cyberpunk042/devsecops-startup-demo/pull/3): plan 2 to add, apply 2 added |
| Reads of the audit log recorded | ✅ one trail file read by `admin` at 20:34:07 appears in the access logs with its key, size and caller; the line arrived about 73 minutes later | Below |

### §7, the account after the apply

```text
CloudTrail account-trail   IsLogging: true, LatestDeliveryError: null
GuardDuty detector         ENABLED, FindingPublishingFrequency: FIFTEEN_MINUTES
  ENABLED   S3_DATA_EVENTS, EKS_AUDIT_LOGS, EBS_MALWARE_PROTECTION,
            RDS_LOGIN_EVENTS, LAMBDA_NETWORK_LOGS, AI_PROTECTION
  DISABLED  RUNTIME_MONITORING (needs an agent), AI_ANALYST (preview)
```

### §8, the alert path

```text
create-sample-findings   UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS, severity 8.0
EventBridge guardduty-findings   Invocations 1, FailedInvocations 0
SNS security-alerts              NumberOfNotificationsDelivered 1, NumberOfNotificationsFailed 0
```

About a minute from the sample finding to the delivery, and the email reached the alert address.

### The access logs

The trail bucket logs every request to `s3-access-logs-183603738914`, under `cloudtrail-183603738914/`, in date-partitioned keys. Logging was turned on at about 19:01 UTC; the first file arrived at 20:12. The first 37 files hold 116 requests, one line each:

```text
 30  PUT.OBJECT        cloudtrail.amazonaws.com           the trail delivering its files
 12  bucket settings   cloudtrail.amazonaws.com           checking the bucket before writing
 46  bucket settings   assumed-role/terraform-apply       applies
 19  bucket settings   assumed-role/terraform-plan        plans
  9  bucket settings   AWSServiceRoleForAccessAnalyzer    Access Analyzer's scan
```

### Read test: one trail file, read on purpose

The access logs only matter if they record someone reading the trail. To check, `admin` read one trail file on purpose and then waited for the matching line.

1. At 20:34:06 `admin` listed the trail prefix (`aws s3api list-objects-v2`). At 20:34:07 it read one file (`aws s3api get-object`): `183603738914_CloudTrail_ca-central-1_20261221T1910Z_y3tkJxUPkJaEsKD3.json.gz`, 8703 bytes, encrypted with the trail's KMS key.
2. The line for that read was in log file `2026-12-21-00-00-00-379407F26898EEDE`, written to the access-log bucket at 21:47:01. That is about 73 minutes after the read. Lines that arrive this late are normal: AWS calls server access logging "best effort".
3. Fields of the line:

| Field | Value |
|---|---|
| Time | `[21/Dec/2026:20:34:07 +0000]` |
| Requester | `arn:aws:iam::183603738914:user/admin` |
| Operation | `REST.GET.OBJECT` |
| Key | `AWSLogs/183603738914/CloudTrail/ca-central-1/2026/12/21/183603738914_CloudTrail_ca-central-1_20261221T1910Z_y3tkJxUPkJaEsKD3.json.gz` |
| Status, bytes sent | `200`, `8703` |
| User agent | `aws-cli/2.44.5 … md/command#s3api.get-object` |

So a person who reads the audit trail leaves a record of it: who, what file, when and how many bytes.

Only one other file read appears, at 20:34:00. That was an earlier `admin` read of the zero-byte folder marker `AWSLogs/183603738914/CloudTrail/`, a mistake on my part that was then redone on a real file. Up to the latest request logged (20:59:06), there are no other reads.

---

## 2. What broke, and what changed in the catalogue

Each finding was fixed in the portfolio, in [cyberpunk042/portfolio#48](https://github.com/cyberpunk042/portfolio/pull/48), and the code fixes were ported here by pull request.

| # | Found | Fix |
|---|---|---|
| 1 | `infra/.gitignore` re-included `terraform.tfvars` with an unanchored rule, so `infra/bootstrap/terraform.tfvars` would have been committed | `!/terraform.tfvars`; fixed here before the first push |
| 2 | §4's `aws configure sso` needs IAM Identity Center with an organization instance; a standalone account can only have an account instance, and creating an organization moves a free account to the paid plan | §4 documents `aws login` (AWS CLI 2.32+, policy `SignInLocalDevelopmentAccess`) for standalone accounts |
| 3 | §6.1 commits the security contact's email and phone, which a public repository publishes | §6.1 says so and suggests role addresses |
| 4 | Trivy AWS-0163: no access logging on the trail bucket. The exception said reads were in the trail; reading a log file is a data event, which the trail does not record | A dedicated access-log bucket, built to AWS's rules for a log destination ([pull request #1](https://github.com/cyberpunk042/devsecops-startup-demo/pull/1)); the same in Scale-up for its archive and Config history |
| 5 | The portfolio's CI scanned without the workflow's `TF_VAR_*`, so it could not see finding 4 | Per-example variable files for Trivy, checked against each workflow |
| 6 | With those variables, Trivy saw GCP-0077 in two MLOps stacks | Recorded beside the existing Checkov decision: Data Access audit logs, which Google recommends over usage logs |
| 7 | A local `infra/bootstrap/terraform.tfvars` makes one bootstrap test fail on a laptop (it checks a default); CI has no such file | Noted; not a defect of the stack |
| 8 | GuardDuty refuses every call on the free account plan (`SubscriptionRequiredException`) | §1 requires the paid plan, with a check |
| 9 | Dependabot's `npm` placeholder failed weekly; the Terraform providers had no update entry | §2 says to replace or delete it and to add `terraform` ([pull request #2](https://github.com/cyberpunk042/devsecops-startup-demo/pull/2)) |
| 10 | GuardDuty listed two plans the stack did not name | Named in all three DevSecOps stacks ([pull request #3](https://github.com/cyberpunk042/devsecops-startup-demo/pull/3)) |

## 3. Not covered by this run

- **Pull requests from someone else.** The ruleset was applied with `required_approvals = 0`, for a team of one; the default of one approval was not exercised.
- **A real threat.** The alert path was tested with GuardDuty's sample finding, which is marked as a sample.
- **Retention.** The 365-day lifecycle rules exist; nothing has aged into them.
