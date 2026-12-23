# Hardened stack

`terraform/hardened/` is the same lab with each escalation path fixed. It deploys **next to** the
baseline (resources are prefixed `lab-hard-` instead of `lab-`), so both can be attacked and compared
in the same account. It costs nothing: it is IAM only.

## What was fixed

| ID | Baseline weakness | Hardened | Re-attack check |
|---|---|---|---|
| S1 | `iam:CreatePolicyVersion` on its own policy | Removed. The role can only read its policy. | `CreatePolicyVersion` denied |
| S2 | `iam:PassRole` to an admin role + create/invoke Lambda | No `PassRole`, no `CreateFunction`; the Lambda role has basic logging only | Policy simulator says deny (Lambda is blocked here, so it cannot be run) |
| S3 | `iam:UpdateAssumeRolePolicy` on an admin role | Removed; the target role is read-only | `UpdateAssumeRolePolicy` denied |
| S4 | `iam:AttachRolePolicy` on itself, any policy | Removed | `AttachRolePolicy` denied |
| S5 | `start -> mid -> admin` role chain | `mid` no longer trusts `start`; the end of the chain is read-only | `start` assuming `mid` denied, and `start` assuming the target directly denied |
| S6 | `iam:CreateAccessKey` on an admin user | Removed; the target user is read-only | `CreateAccessKey` denied |

Two rules applied everywhere: no start role keeps any permission that writes IAM or assumes another
role, and **no role or user in the stack holds `AdministratorAccess`**. The baseline's "admin" targets
are read-only here. In a real organization an administrator would be a break-glass role defined outside
this stack, behind MFA; the Rego gate rejects any `AdministratorAccess` attachment to enforce that.

**S5 is fixed in the trust policy, not the identity policy.** In the same account a trust policy that
names a role is enough to let it assume the role (S3 proved this), so removing only the start role's
`sts:AssumeRole` permission would not have broken the chain.

## Apply and verify

```bash
cd terraform/hardened
grep '^operator_arn' ../baseline/terraform.tfvars > terraform.tfvars
terraform init
terraform apply          # review the plan: roles, policies and one user, nothing else
cd ../..
attacks/verify_hardened.sh
```

If apply fails with "Invalid principal in policy", IAM has not finished propagating a new role: run
`terraform apply` again.

`verify_hardened.sh` runs as `lab-operator` and prints a PASS or FAIL per check. A denial only counts
when a control first proves the role's session works (`iam:GetRole` on itself), and only an
`AccessDenied` counts as blocked; any other failure is reported as inconclusive. The payloads are
harmless, and if a fix had not worked the script removes whatever it created and reports FAIL. For S5
it also proves the second hop (`mid` to the target) still works, so the break is exactly at hop 1.

**Result, 2026-12-23, real lab account: 14 of 14 checks passed.** An earlier run showed 3 failures that
were a bug in this script (S5's `assume-role` calls used one-letter session names, which AWS rejects
before checking permissions). The script reported them as inconclusive instead of "blocked", and they
passed once fixed.

Tear down with `terraform destroy` in `terraform/hardened`.

## What the Rego gate checks on this config

`policy/run_tests.sh` plans `terraform/hardened` offline (no AWS credentials) and requires 0
violations. It then puts each weakness back, one at a time, using the files in
`policy/fixtures/mutations/`, and requires the gate to block every one.

That mutation step found a real hole in the gate. A policy written as inline `jsonencode(...)` that
mentions the ARN of a resource created in the same plan is unknown until apply, so its contents are
not in the plan, and the gate passed it silently. Four of the six re-introduced weaknesses went
through. The gate now fails closed: a policy it cannot read, and that is not built from
`aws_iam_policy_document`, is rejected.

## Limits

- The gate checks actions, not who can reach what. It has no model of role chains, so it catches S5
  only because the end of the chain is an administrator. A chain that ends in a non-admin role passes.
- `verify_hardened.sh` shows the escalation primitives are denied. It does not prove there is no other
  path in the account; that is what a path-finding tool is for, and PMapper has not been re-run
  against the hardened stack.
- S2 is verified only at the policy level, with the IAM policy simulator. In the real run the simulator
  reported `iam:PassRole` as `implicitDeny` (this stack's fix) and `lambda:CreateFunction` as
  `explicitDeny`. This stack contains no explicit deny, so that one most likely comes from the
  organization policy that blocks Lambda, an independent second reason S2 cannot run here.
