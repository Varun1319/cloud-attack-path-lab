# S6 hardened: the start role cannot create access keys for anyone, and the target user holds
# read-only rights instead of AdministratorAccess.
# Baseline weakness: iam:CreateAccessKey on a user that carried AdministratorAccess.
# (A role session has no aws:username, so scoping CreateAccessKey to "the caller's own user" is not
# possible for a role; removing the permission is the fix.)

resource "aws_iam_role" "s6_start" {
  name               = "${var.name_prefix}-s6-start"
  assume_role_policy = data.aws_iam_policy_document.operator_trust.json

  tags = { Scenario = "S6" }
}

# No access keys and no console password, same as the baseline. force_destroy lets
# `terraform destroy` remove the user even if a key was ever attached outside Terraform.
resource "aws_iam_user" "s6_target" {
  name          = "${var.name_prefix}-s6-target"
  force_destroy = true

  tags = { Scenario = "S6" }
}

resource "aws_iam_user_policy_attachment" "s6_target" {
  user       = aws_iam_user.s6_target.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

data "aws_iam_policy_document" "s6_start" {
  statement {
    sid       = "ReadOwnRole"
    actions   = ["iam:GetRole"]
    resources = [aws_iam_role.s6_start.arn]
  }
}

resource "aws_iam_policy" "s6_start" {
  name   = "${var.name_prefix}-s6-start-policy"
  policy = data.aws_iam_policy_document.s6_start.json

  tags = { Scenario = "S6" }
}

resource "aws_iam_role_policy_attachment" "s6_start" {
  role       = aws_iam_role.s6_start.name
  policy_arn = aws_iam_policy.s6_start.arn
}
