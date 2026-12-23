# S2: iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction.
# INTENTIONALLY VULNERABLE. See scenarios/GROUND_TRUTH.md.
# The admin role exists only in this throwaway lab account, which must hold nothing real.

resource "aws_iam_role" "s2_start" {
  name               = "${var.name_prefix}-s2-start"
  assume_role_policy = data.aws_iam_policy_document.operator_trust.json

  tags = { Scenario = "S2" }
}

data "aws_iam_policy_document" "lambda_trust" {
  statement {
    sid     = "LambdaAssume"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "s2_lambda_admin" {
  name               = "${var.name_prefix}-s2-lambda-admin"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json

  tags = { Scenario = "S2" }
}

resource "aws_iam_role_policy_attachment" "s2_lambda_admin" {
  role       = aws_iam_role.s2_lambda_admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

data "aws_iam_policy_document" "s2_start" {
  statement {
    sid       = "VulnerablePassPrivilegedRole"
    actions   = ["iam:PassRole"]
    resources = [aws_iam_role.s2_lambda_admin.arn]
  }

  statement {
    sid     = "CreateAndInvokeLambda"
    actions = ["lambda:CreateFunction", "lambda:InvokeFunction"]
    resources = [
      "arn:aws:lambda:${var.region}:${data.aws_caller_identity.current.account_id}:function:*"
    ]
  }
}

resource "aws_iam_policy" "s2_start" {
  name   = "${var.name_prefix}-s2-start-policy"
  policy = data.aws_iam_policy_document.s2_start.json

  tags = { Scenario = "S2" }
}

resource "aws_iam_role_policy_attachment" "s2_start" {
  role       = aws_iam_role.s2_start.name
  policy_arn = aws_iam_policy.s2_start.arn
}
