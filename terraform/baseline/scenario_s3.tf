# S3: iam:UpdateAssumeRolePolicy on a privileged role.
# INTENTIONALLY VULNERABLE. See scenarios/GROUND_TRUTH.md.
# IAM only, so it costs nothing and does not depend on any other AWS service.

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

# Only the EC2 service can assume this role today, so nobody can use its administrator rights
# until its trust policy is rewritten.
resource "aws_iam_role" "s3_admin" {
  name               = "${var.name_prefix}-s3-admin"
  assume_role_policy = data.aws_iam_policy_document.ec2_trust.json

  tags = { Scenario = "S3" }
}

resource "aws_iam_role_policy_attachment" "s3_admin" {
  role       = aws_iam_role.s3_admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

data "aws_iam_policy_document" "s3_start" {
  statement {
    sid       = "VulnerableEditTrust"
    actions   = ["iam:UpdateAssumeRolePolicy"]
    resources = [aws_iam_role.s3_admin.arn]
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
