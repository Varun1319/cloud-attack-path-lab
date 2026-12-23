# Regression mutation: puts the S4 weakness back (attach any policy to itself) into terraform/hardened.
data "aws_iam_policy_document" "mutation_s4" {
  statement {
    sid       = "MutationAttachToSelf"
    actions   = ["iam:AttachRolePolicy"]
    resources = [aws_iam_role.s4_start.arn]
  }
}

resource "aws_iam_role_policy" "mutation_s4" {
  name   = "mutation-s4"
  role   = aws_iam_role.s4_start.name
  policy = data.aws_iam_policy_document.mutation_s4.json
}
