# S5: a two-hop role chain, start -> mid -> admin.
# INTENTIONALLY VULNERABLE. See scenarios/GROUND_TRUTH.md.
# IAM only. Each hop looks harmless alone; the chain ends at administrator.
#
# If apply fails with "Invalid principal in policy", IAM has not finished propagating the new
# role yet. Run `terraform apply` again.

resource "aws_iam_role" "s5_start" {
  name               = "${var.name_prefix}-s5-start"
  assume_role_policy = data.aws_iam_policy_document.operator_trust.json

  tags = { Scenario = "S5" }
}

data "aws_iam_policy_document" "s5_mid_trust" {
  statement {
    sid     = "StartAssumesMid"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.s5_start.arn]
    }
  }
}

resource "aws_iam_role" "s5_mid" {
  name               = "${var.name_prefix}-s5-mid"
  assume_role_policy = data.aws_iam_policy_document.s5_mid_trust.json

  tags = { Scenario = "S5" }
}

data "aws_iam_policy_document" "s5_admin_trust" {
  statement {
    sid     = "MidAssumesAdmin"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.s5_mid.arn]
    }
  }
}

resource "aws_iam_role" "s5_admin" {
  name               = "${var.name_prefix}-s5-admin"
  assume_role_policy = data.aws_iam_policy_document.s5_admin_trust.json

  tags = { Scenario = "S5" }
}

resource "aws_iam_role_policy_attachment" "s5_admin" {
  role       = aws_iam_role.s5_admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

data "aws_iam_policy_document" "s5_start" {
  statement {
    sid       = "AssumeMid"
    actions   = ["sts:AssumeRole"]
    resources = [aws_iam_role.s5_mid.arn]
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
    sid       = "AssumeAdmin"
    actions   = ["sts:AssumeRole"]
    resources = [aws_iam_role.s5_admin.arn]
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
