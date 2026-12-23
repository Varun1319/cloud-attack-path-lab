# Regression mutation: puts the S2 weakness back (PassRole plus Lambda create) into terraform/hardened.
data "aws_iam_policy_document" "mutation_s2" {
  statement {
    sid       = "MutationPassRole"
    actions   = ["iam:PassRole"]
    resources = [aws_iam_role.s2_lambda_exec.arn]
  }

  statement {
    sid       = "MutationCreateFunction"
    actions   = ["lambda:CreateFunction"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "mutation_s2" {
  name   = "mutation-s2"
  role   = aws_iam_role.s2_start.name
  policy = data.aws_iam_policy_document.mutation_s2.json
}
