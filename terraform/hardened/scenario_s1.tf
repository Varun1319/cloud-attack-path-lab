# S1 hardened: the role can read its own policy but can no longer write a new version of it.
# Baseline weakness: iam:CreatePolicyVersion on the policy attached to itself.

locals {
  s1_policy_name = "${var.name_prefix}-s1-dev-policy"
  # Built by hand because a policy cannot reference its own ARN.
  s1_policy_arn = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:policy/${local.s1_policy_name}"
}

resource "aws_iam_role" "s1_start" {
  name               = "${var.name_prefix}-s1-start"
  assume_role_policy = data.aws_iam_policy_document.operator_trust.json

  tags = { Scenario = "S1" }
}

data "aws_iam_policy_document" "s1_dev" {
  statement {
    sid       = "ReadOwnPolicy"
    actions   = ["iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions"]
    resources = [local.s1_policy_arn]
  }

  statement {
    sid       = "ReadOwnRole"
    actions   = ["iam:GetRole"]
    resources = [aws_iam_role.s1_start.arn]
  }
}

resource "aws_iam_policy" "s1_dev" {
  name   = local.s1_policy_name
  policy = data.aws_iam_policy_document.s1_dev.json

  tags = { Scenario = "S1" }
}

resource "aws_iam_role_policy_attachment" "s1" {
  role       = aws_iam_role.s1_start.name
  policy_arn = aws_iam_policy.s1_dev.arn
}
