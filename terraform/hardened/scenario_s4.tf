# S4 hardened: the role has no iam:AttachRolePolicy at all.
# Baseline weakness: iam:AttachRolePolicy on its own ARN with no limit on which policy it attaches.
# (A narrower fix would keep the action and add an iam:PolicyARN condition naming allowed policies;
# removing it is simpler and also satisfies the Rego gate, which flags the action itself.)

resource "aws_iam_role" "s4_start" {
  name               = "${var.name_prefix}-s4-start"
  assume_role_policy = data.aws_iam_policy_document.operator_trust.json

  tags = { Scenario = "S4" }
}

data "aws_iam_policy_document" "s4_start" {
  statement {
    sid       = "ReadOwnRole"
    actions   = ["iam:GetRole"]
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
