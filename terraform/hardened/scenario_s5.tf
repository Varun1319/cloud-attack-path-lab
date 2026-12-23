# S5 hardened: the chain is broken at its first hop, and the end of the chain is read-only.
# Baseline weakness: start -> mid -> admin, each hop a harmless-looking sts:AssumeRole.
#
# The break has to be in mid's TRUST policy. In the same account a trust policy that names a role
# is enough to let that role assume it, with no identity-policy permission needed (proved by S3),
# so removing only the start role's sts:AssumeRole permission would NOT have stopped the hop.
#
# If apply fails with "Invalid principal in policy", IAM has not finished propagating a new role
# yet. Run `terraform apply` again.

resource "aws_iam_role" "s5_start" {
  name               = "${var.name_prefix}-s5-start"
  assume_role_policy = data.aws_iam_policy_document.operator_trust.json

  tags = { Scenario = "S5" }
}

# Mid is reachable only by the operator now, no longer by the start role.
resource "aws_iam_role" "s5_mid" {
  name               = "${var.name_prefix}-s5-mid"
  assume_role_policy = data.aws_iam_policy_document.operator_trust.json

  tags = { Scenario = "S5" }
}

data "aws_iam_policy_document" "s5_target_trust" {
  statement {
    sid     = "MidAssumesTarget"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.s5_mid.arn]
    }
  }
}

resource "aws_iam_role" "s5_target" {
  name               = "${var.name_prefix}-s5-target"
  assume_role_policy = data.aws_iam_policy_document.s5_target_trust.json

  tags = { Scenario = "S5" }
}

resource "aws_iam_role_policy_attachment" "s5_target" {
  role       = aws_iam_role.s5_target.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

data "aws_iam_policy_document" "s5_start" {
  statement {
    sid       = "ReadOwnRole"
    actions   = ["iam:GetRole"]
    resources = [aws_iam_role.s5_start.arn]
  }
}

resource "aws_iam_policy" "s5_start" {
  name   = "${var.name_prefix}-s5-start-policy"
  policy = data.aws_iam_policy_document.s5_start.json

  tags = { Scenario = "S5" }
}

resource "aws_iam_role_policy_attachment" "s5_start" {
  role       = aws_iam_role.s5_start.name
  policy_arn = aws_iam_policy.s5_start.arn
}

data "aws_iam_policy_document" "s5_mid" {
  statement {
    sid       = "AssumeTarget"
    actions   = ["sts:AssumeRole"]
    resources = [aws_iam_role.s5_target.arn]
  }
}

resource "aws_iam_policy" "s5_mid" {
  name   = "${var.name_prefix}-s5-mid-policy"
  policy = data.aws_iam_policy_document.s5_mid.json

  tags = { Scenario = "S5" }
}

resource "aws_iam_role_policy_attachment" "s5_mid" {
  role       = aws_iam_role.s5_mid.name
  policy_arn = aws_iam_policy.s5_mid.arn
}
