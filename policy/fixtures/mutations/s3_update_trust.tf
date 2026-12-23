# Regression mutation: puts the S3 weakness back (rewrite a role's trust policy) into terraform/hardened.
data "aws_iam_policy_document" "mutation_s3" {
  statement {
    sid       = "MutationEditTrust"
    actions   = ["iam:UpdateAssumeRolePolicy"]
    resources = [aws_iam_role.s3_target.arn]
  }
}

resource "aws_iam_role_policy" "mutation_s3" {
  name   = "mutation-s3"
  role   = aws_iam_role.s3_start.name
  policy = data.aws_iam_policy_document.mutation_s3.json
}
