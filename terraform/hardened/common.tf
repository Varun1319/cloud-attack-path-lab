data "aws_caller_identity" "current" {}

# Same foothold as the baseline: every "start" role trusts the operator, so a re-attack starts from
# temporary credentials obtained with `aws sts assume-role`.
data "aws_iam_policy_document" "operator_trust" {
  statement {
    sid     = "OperatorAssume"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [var.operator_arn]
    }
  }
}

# Hardening rules applied in every scenario file:
#   1. A start role keeps no permission that writes IAM or assumes another role. Each one gets
#      iam:GetRole on itself only, which attacks/verify_hardened.sh uses to prove the credentials
#      work (so a denial later is a real denial, not a broken session).
#   2. No role or user in this stack holds AdministratorAccess. The baseline's "admin" targets are
#      read-only here. In a real organization an administrator role would be a break-glass role
#      defined outside this stack, behind MFA, which is also what policy/rego/guardrails.rego
#      enforces by rejecting any AdministratorAccess attachment.
#   3. A trust policy is an access grant on its own in the same account (proved by S3), so a chain
#      is broken in the trust policy, not only in the caller's identity policy.
