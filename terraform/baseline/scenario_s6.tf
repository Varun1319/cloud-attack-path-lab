# S6: iam:CreateAccessKey on an administrator user.
# INTENTIONALLY VULNERABLE. See scenarios/GROUND_TRUTH.md.
# IAM only. Added because S2 needs Lambda, which an organization policy blocks in this account.

resource "aws_iam_role" "s6_start" {
  name               = "${var.name_prefix}-s6-start"
  assume_role_policy = data.aws_iam_policy_document.operator_trust.json

  tags = { Scenario = "S6" }
}

# The administrator user starts with no access keys and no console password, so nobody can act as
# it until the attack creates a key. force_destroy lets `terraform destroy` remove the user even
# after the attack has attached a key that Terraform does not know about.
resource "aws_iam_user" "s6_admin" {
  name          = "${var.name_prefix}-s6-admin"
  force_destroy = true

  tags = { Scenario = "S6" }
}

resource "aws_iam_user_policy_attachment" "s6_admin" {
  user       = aws_iam_user.s6_admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

data "aws_iam_policy_document" "s6_start" {
  statement {
    sid       = "VulnerableCreateKeyForAdmin"
    actions   = ["iam:CreateAccessKey"]
    resources = [aws_iam_user.s6_admin.arn]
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
