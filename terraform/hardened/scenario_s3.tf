# S3 hardened: the start role can no longer rewrite any role's trust policy, and the target role
# holds read-only rights instead of AdministratorAccess.
# Baseline weakness: iam:UpdateAssumeRolePolicy on a role that carried AdministratorAccess.

data "aws_iam_policy_document" "ec2_trust" {
  statement {
    sid     = "Ec2Assume"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "s3_start" {
  name               = "${var.name_prefix}-s3-start"
  assume_role_policy = data.aws_iam_policy_document.operator_trust.json

  tags = { Scenario = "S3" }
}

# Same trust as the baseline target (only the EC2 service), so a re-attack that tries to rewrite it
# is a pure no-op if it were ever to succeed.
resource "aws_iam_role" "s3_target" {
  name               = "${var.name_prefix}-s3-target"
  assume_role_policy = data.aws_iam_policy_document.ec2_trust.json

  tags = { Scenario = "S3" }
}

resource "aws_iam_role_policy_attachment" "s3_target" {
  role       = aws_iam_role.s3_target.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

data "aws_iam_policy_document" "s3_start" {
  statement {
    sid       = "ReadOwnRole"
    actions   = ["iam:GetRole"]
    resources = [aws_iam_role.s3_start.arn]
  }
}

resource "aws_iam_policy" "s3_start" {
  name   = "${var.name_prefix}-s3-start-policy"
  policy = data.aws_iam_policy_document.s3_start.json

  tags = { Scenario = "S3" }
}

resource "aws_iam_role_policy_attachment" "s3_start" {
  role       = aws_iam_role.s3_start.name
  policy_arn = aws_iam_policy.s3_start.arn
}
