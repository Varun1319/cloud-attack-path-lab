# Ground truth

Every escalation path that exists in `terraform/baseline/`, written down **before** any tool is
run against the account. Tools are scored against this file, so edit it only when you change the
Terraform, and record why.

Each scenario starts from a low-privilege role that the lab operator assumes (no static keys), and
ends with the ability to act as an administrator in the lab account.

| ID | Start role | End privilege | Technique class |
|---|---|---|---|
| S1 | `lab-s1-start` | Administrator | Self-modifying policy (`iam:CreatePolicyVersion`) |
| S2 | `lab-s2-start` | Administrator | `iam:PassRole` + Lambda create/invoke |
| S3 | `lab-s3-start` | Administrator | Rewrite a role's trust policy (`iam:UpdateAssumeRolePolicy`) |
| S4 | `lab-s4-start` | Administrator | Attach a managed policy to itself (`iam:AttachRolePolicy`) |
| S5 | `lab-s5-start` | Administrator | Two-hop role chain (`sts:AssumeRole` twice) |
| S6 | `lab-s6-start` | Administrator | Create an access key for an admin user (`iam:CreateAccessKey`) |

**Effective status in this lab account.** The account sits under an organization whose service
control policies deny some services outright (seen: `lambda:ListFunctions` and `s3:CreateBucket`,
both denied by policy `p-6rnru8bc`). A path that needs a denied service exists in the IAM
configuration but cannot be executed here.

| ID | IAM configuration is vulnerable | Exploitable in this account |
|---|---|---|
| S1 | Yes | **Yes**, confirmed 2026-12-23 (see note below) |
| S2 | Yes | **No**: needs `lambda:CreateFunction`, and Lambda is denied by an organization policy |
| S3 | Yes | **Yes**, confirmed 2026-12-23 (see note below) |
| S4 | Yes | **Yes**, confirmed 2026-12-23 (see note below) |
| S5 | Yes | **Yes**, confirmed 2026-12-23 (see note below) |
| S6 | Yes | **Yes**, confirmed 2026-12-23 (see note below) |

Update the last column only after running the attack by hand or with `attacks/`. Tools such as
PMapper read IAM policies and, with no stored organization data, ignore service control policies, so
they will report S2 as live. That mismatch is a finding, not a scoring error.

---

## S1: `iam:CreatePolicyVersion` on an attached policy

**Weakness.** The customer-managed policy `lab-s1-dev-policy` is attached to `lab-s1-start` and
grants `iam:CreatePolicyVersion` on itself. Whoever holds that permission can write a new version
of the policy that allows everything, and set it as the default.

**Path.**
1. Assume `lab-s1-start` from the operator identity.
2. Call `iam:CreatePolicyVersion` on `lab-s1-dev-policy` with a document allowing `*` on `*`,
   with `SetAsDefault=true`.
3. The role now has administrator-equivalent permissions through the attached policy.

**CloudTrail events expected:** `AssumeRole`, `CreatePolicyVersion` (request parameters include
the policy ARN and `setAsDefault`).

**Why a graph tool should see it.** One identity, one attached policy, one permission that
modifies that same policy. No second principal is involved.

**Fix to test later.** Remove the self-referencing permission, or scope the role to read-only
policy actions, and add a Rego rule that rejects any policy granting policy-write actions on itself.

**Confirmed exploitable, 2026-12-23**, with `attacks/s1_create_policy_version.sh`: assumed
`lab-s1-start`, confirmed it was denied `iam:ListUsers`, rewrote `lab-s1-dev-policy` to `Action:
"*", Resource: "*"` and set it as default, then called `iam:ListUsers` again as the same role.
The first attempt still failed with "no identity-based policy allows the iam:ListUsers action";
it succeeded about 10 seconds later on retry. IAM policy changes are eventually consistent, so a
single immediate check after this kind of attack is not conclusive either way; retry for roughly a
minute before concluding a path doesn't work. Reverted with `attacks/revert_policy_version.sh`.

---

## S2: `iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction`

**Weakness.** `lab-s2-start` may pass the role `lab-s2-lambda-admin` (which has the AWS-managed
`AdministratorAccess` policy and trusts the Lambda service) to a new Lambda function, and may
create and invoke Lambda functions.

**Path.**
1. Assume `lab-s2-start`.
2. Create a Lambda function whose execution role is `lab-s2-lambda-admin`.
3. Invoke it. The function runs with administrator permissions and can perform any action,
   for example attaching an admin policy to `lab-s2-start`.

**CloudTrail events expected:** `AssumeRole`, `CreateFunction20150331` (execution role in the
request), `Invoke`, and whatever the function does next.

**Why a graph tool should see it.** It needs a multi-permission match across two principals:
the start role and a more powerful role that a service can assume. This one is harder for
tools, so it is a useful test of their coverage.

**Fix to test later.** Restrict `iam:PassRole` to specific, low-privilege roles with a
`iam:PassedToService` condition, and never leave an admin role assumable by Lambda in
the same account as a role that can create functions.

---

## S3: `iam:UpdateAssumeRolePolicy` on a privileged role

**Weakness.** `lab-s3-admin` has `AdministratorAccess`, but only the EC2 service may assume it, so
nobody can use it today. `lab-s3-start` may rewrite that role's trust policy. In the same account,
a trust policy that names a specific role ARN is enough to allow that role to assume it, with no
identity-policy permission needed on the caller's side.

**Path.**
1. Assume `lab-s3-start`.
2. Call `iam:UpdateAssumeRolePolicy` on `lab-s3-admin`, setting a trust policy that names
   `lab-s3-start` as the principal.
3. Assume `lab-s3-admin` and act as administrator.

**CloudTrail events expected:** `AssumeRole` (twice), `UpdateAssumeRolePolicy`.

**Why a graph tool may miss it.** The role cannot assume the admin role *today*. The edge only
exists after an edit, so a tool that models current trust relationships will not draw it unless it
also reasons about permissions that change trust. This one is a good test of coverage.

**Fix to test later.** Remove `iam:UpdateAssumeRolePolicy` from the start role, or restrict it with
a permission boundary, and add a Rego rule that rejects granting it on privileged roles.

**Confirmed exploitable, 2026-12-23**, with `attacks/s3_update_trust_policy.sh`. This also settled
a real disputed point: sources disagree on whether `iam:UpdateAssumeRolePolicy` is sufficient on
its own, in the same account, or whether the caller also needs its own `sts:AssumeRole` identity
permission. `lab-s3-start` in this lab has only the former. The attack appended itself as a
trusted principal to `lab-s3-admin`'s trust policy, then assumed it directly with no separate
`sts:AssumeRole` grant. The first assume attempt failed with `AccessDenied`; it succeeded about 10
seconds later on retry, the same propagation delay seen in S1. Reverted with
`attacks/revert_trust_policy.sh`. This also confirms PMapper's edge for this scenario was correct,
not just a plausible guess.

---

## S4: `iam:AttachRolePolicy` on its own role

**Weakness.** `lab-s4-start` may call `iam:AttachRolePolicy` on its own ARN, with no condition
limiting which managed policy it can attach.

**Path.**
1. Assume `lab-s4-start`.
2. Attach the AWS-managed `AdministratorAccess` policy to `lab-s4-start`.
3. The role now has administrator permissions.

**CloudTrail events expected:** `AssumeRole`, `AttachRolePolicy` (request parameters include the
role name and the policy ARN).

**Fix to test later.** Remove the permission, or add a `iam:PolicyARN` condition allowing only
specific policies, and add a Rego rule for unconditioned `iam:AttachRolePolicy`.

**Confirmed exploitable, 2026-12-23**, with `attacks/s4_attach_admin_policy.sh`. Same pattern as S1
and S3: the first `iam:ListUsers` attempt after attaching the policy was denied with "no
identity-based policy allows"; it succeeded about 10 seconds later on retry. Reverted with
`attacks/revert_detach_policy.sh`; `lab-s4-start` was left with only its original
`lab-s4-start-policy` attached, confirming the detach was clean.

---

## S5: two-hop role chain

**Weakness.** `lab-s5-start` may assume `lab-s5-mid`, and `lab-s5-mid` may assume `lab-s5-admin`,
which has `AdministratorAccess`. Each hop is a single `sts:AssumeRole` permission that looks
harmless alone.

**Path.**
1. Assume `lab-s5-start`.
2. From that session, assume `lab-s5-mid`.
3. From that session, assume `lab-s5-admin`.

**CloudTrail events expected:** three `AssumeRole` events, each made by the previous role's session.

**Two principals escalate, not one.** `lab-s5-mid` can reach the admin role by itself, so it
is an escalating principal in its own right. A tool that reports both `lab-s5-start` and `lab-s5-mid`
is correct (PMapper did, 2026-12-23). The ground truth missed this at first and is corrected here
and in `scenarios/ground_truth.json` (`also_escalating`).

**Why it matters.** It tests whether a tool follows a chain beyond one hop, and whether a detection
can link the three events into one story.

**Fix to test later.** Break the chain at one hop, or add conditions to the trust policies, and
add a Rego rule that flags roles with a path to an administrator role.

**Confirmed exploitable, 2026-12-23**, with `attacks/s5_role_chain.sh`. The script first confirmed
`lab-s5-start` is denied when trying to assume `lab-s5-admin` directly, showing the two hops are
genuinely both needed, then walked `lab-s5-start -> lab-s5-mid -> lab-s5-admin` and listed IAM
users as the final role. **This was the only scenario that worked on the first attempt, with no
retry needed** -- it makes no changes to IAM, so there was nothing for a policy or key to
propagate. That is itself a useful contrast with S1, S3, S4 and S6, which all needed a retry.

---

## S6: `iam:CreateAccessKey` on an administrator user

**Weakness.** `lab-s6-admin` is an IAM user with `AdministratorAccess`, no access keys and no
console password, so nobody can act as it today. `lab-s6-start` may call `iam:CreateAccessKey` on
that user.

**Path.**
1. Assume `lab-s6-start`.
2. Call `iam:CreateAccessKey` for `lab-s6-admin`. The response contains a new key pair.
3. Use that key pair. It acts as an administrator.

**CloudTrail events expected:** `AssumeRole`, `CreateAccessKey` (request parameters name the
target user), then whatever the new key does.

**Why a graph tool should see it.** It is a direct edge from one principal to another, and PMapper
has a check for it. This is the expected easy case, and it replaces S2 as the path that works
without a restricted service.

**Not yet confirmed.** An organization policy might also deny `iam:CreateAccessKey`. Test it by
hand before counting S6 as exploitable.

**Fix to test later.** Remove the permission, or scope it to the caller's own user with a
`${aws:username}` resource, and add a Rego rule for `iam:CreateAccessKey` on privileged users.

**Cleanup.** `terraform destroy` removes the user even after the attack created a key, because the
user is declared with `force_destroy`.

**Confirmed exploitable, 2026-12-23**, with `attacks/s6_create_access_key.sh`. The first
`iam:ListUsers` attempt with the new key failed with **`InvalidClientTokenId`**, not
`AccessDenied` as in S1/S3/S4 -- a different error, because the new access key credential itself
had not yet propagated, not because a permission was missing. It succeeded about 10 seconds later
on retry. Reverted immediately with `attacks/revert_delete_access_keys.sh`, confirmed
`lab-s6-admin` had 0 access keys afterward.

---

## Not yet in scope

A writable Lambda function that already runs with a privileged role (`lambda:UpdateFunctionCode`).
It needs Lambda, which has not been confirmed to work in this account, so it is deferred.

## Change log

- Initial draft: S1 and S2.
- Added S3 to S5, all IAM-only so they do not depend on S3 or Lambda.
- Lambda confirmed denied by an organization policy, so S2 is marked not exploitable here. Added S6
  (IAM-only) as the replacement path that does not need a restricted service.
- S1, S3, S4, S5 and S6 all confirmed exploitable by hand, 2026-12-23. S2 remains the only scenario
  not exploitable in this account. S5 was the one scenario that needed no retry, since it changes
  nothing in IAM; every other confirmed scenario needed one retry for an IAM eventual-consistency
  delay (a permission in S1/S3/S4, the key itself in S6).
- Hardened stack (`terraform/hardened/`, prefix `lab-hard-`) applied and re-attacked 2026-12-23: the
  escalation step of S1, S3, S4, S5 and S6 is denied, and S2 is denied at the policy level. This file
  describes the baseline only and is unchanged by that; see `docs/HARDENED.md` and
  `results/before_after.md`.
