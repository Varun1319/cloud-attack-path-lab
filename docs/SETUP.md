# Setup (Phase 0)

Everything here is done by you, in your own terminal and browser. Never paste AWS access keys,
secret keys or session tokens into a chat, an issue or a commit.

## 1. Create the lab account

- Create a **new, standalone AWS account** and choose the **Free plan**. Use an email address that
  is not already tied to another AWS account.
- **Do not join it to an AWS Organization.** AWS says joining one upgrades a Free plan account to
  Paid, and that can't be undone.
- Turn on MFA for the root user, then stop using root. Root is only for billing and recovery.
- The account must hold nothing real: no personal data, no production resources.

## 2. Set a billing alert before anything else

In the AWS console: Billing, then Budgets, then create a cost budget of about 5 USD with an email
alert at 80 percent. Check the Billing page again after the first week to see what is actually
being charged. Current pricing details are in the project plan; verify them on AWS's own pages.

## 3. Create an operator identity

Create an IAM user (for example `lab-operator`) with no console access and the AWS-managed
`AdministratorAccess` policy. Terraform needs it to create IAM roles and a trail. This is the
identity the vulnerable start roles trust, so its ARN goes into `terraform.tfvars` below. The
access key is its only credential: do not download it as a file, enter it with `aws configure`,
and delete the key when you finish the lab.

Prefer IAM Identity Center with short-lived credentials if you are comfortable setting it up.
If you use an access key instead, create it in the console, then store it with `aws configure`
in your own terminal. Delete the key when the lab is finished.

## 4. Install the tools

```bash
brew install awscli
brew tap hashicorp/tap && brew install hashicorp/tap/terraform
aws sts get-caller-identity      # should print the lab account and your operator ARN
terraform version                # 1.5.0 or newer
```

## 5. Build the baseline

```bash
cd terraform/baseline
cp terraform.tfvars.example terraform.tfvars
# edit terraform.tfvars: set operator_arn to the ARN printed by get-caller-identity
terraform init
terraform plan        # read it; it should create the trail, one bucket, and the S1 and S2 IAM resources
terraform apply
```

`terraform.tfvars` and all state files are gitignored. Keep them out of every commit.

## 6. Make CloudTrail queryable in Athena

1. In the console, open Athena and set a query result location (a small S3 bucket of your own).
2. Open `docs/athena-cloudtrail-table.sql`, replace the two placeholders, and run it.
   The bucket name is the `trail_bucket` output from `terraform output`.
3. Smoke test: assume a start role, then query for the call.

```bash
aws sts assume-role \
  --role-arn "$(terraform output -json start_roles | python3 -c 'import sys,json;print(json.load(sys.stdin)["S1"])')" \
  --role-session-name smoke-test
```

```sql
SELECT eventTime, eventName, userIdentity.arn
FROM cloudtrail_logs
WHERE eventName = 'AssumeRole'
ORDER BY eventTime DESC
LIMIT 10;
```

Logs take several minutes to arrive. **Phase 0 is done when that query returns your call.**

## 7. Tear down

```bash
terraform destroy
```

Terraform removes the trail, the log bucket and the IAM resources. It does **not** remove the
Athena result bucket or the Athena table, because you created those by hand. Delete them yourself
when you finish a session. Run `terraform apply` again to rebuild, and note that the S1 policy is
restored to its original document at that point.

## Next

Walk each path in `scenarios/GROUND_TRUTH.md` by hand once, then move to Phase 2 (path-finding
tools). The attack scripts come in Phase 3.
