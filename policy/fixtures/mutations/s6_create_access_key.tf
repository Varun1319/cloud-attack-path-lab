# Regression mutation: puts the S6 weakness back (create keys for another user) into terraform/hardened.
data "aws_iam_policy_document" "mutation_s6" {
  statement {
    sid       = "MutationCreateKey"
    actions   = ["iam:CreateAccessKey"]
    resources = [aws_iam_user.s6_target.arn]
  }
}

resource "aws_iam_role_policy" "mutation_s6" {
  name   = "mutation-s6"
  role   = aws_iam_role.s6_start.name
  policy = data.aws_iam_policy_document.mutation_s6.json
}
