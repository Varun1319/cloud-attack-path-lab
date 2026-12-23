# Regression mutation: an inline jsonencode() policy that mentions a resource ARN created in the
# same plan. Its text is unknown until apply, so the guardrails cannot read the actions in it. The
# gate must reject it as uninspectable (rule 5) instead of passing it, which is what it did before
# that rule existed: this exact shape let four of the six weaknesses through.
resource "aws_iam_role_policy" "mutation_unreadable" {
  name = "mutation-unreadable"
  role = aws_iam_role.s4_start.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["iam:AttachRolePolicy"]
      Resource = aws_iam_role.s4_start.arn
    }]
  })
}
