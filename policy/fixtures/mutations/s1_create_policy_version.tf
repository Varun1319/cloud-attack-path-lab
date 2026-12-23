# Regression mutation: puts the S1 weakness back into terraform/hardened.
resource "aws_iam_role_policy" "mutation_s1" {
  name = "mutation-s1"
  role = aws_iam_role.s1_start.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["iam:CreatePolicyVersion"]
      Resource = local.s1_policy_arn
    }]
  })
}
