# S4: iam:AttachRolePolicy on the role's own ARN.
# INTENTIONALLY VULNERABLE. See scenarios/GROUND_TRUTH.md.
# IAM only, so it costs nothing and does not depend on any other AWS service.

resource "aws_iam_role" "s4_start" {
  name               = "${var.name_prefix}-s4-start"
  assume_role_policy = data.aws_iam_policy_document.operator_trust.json

  tags = { Scenario = "S4" }
}

# No condition limits which managed policy can be attached, so AdministratorAccess is allowed.
data "aws_iam_policy_document" "s4_start" {
  statement {
    sid       = "VulnerableAttachToSelf"
    actions   = ["iam:AttachRolePolicy"]
    resources = [aws_iam_role.s4_start.arn]
  }
}

resource "aws_iam_policy" "s4_start" {
  name   = "${var.name_prefix}-s4-start-policy"
  policy = data.aws_iam_policy_document.s4_start.json

  tags = { Scenario = "S4" }
}

resource "aws_iam_role_policy_attachment" "s4_start" {
  role       = aws_iam_role.s4_start.name
  policy_arn = aws_iam_policy.s4_start.arn
}
