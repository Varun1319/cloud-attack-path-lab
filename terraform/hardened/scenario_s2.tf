# S2 hardened: no iam:PassRole and no lambda:CreateFunction on the start role, and the Lambda
# execution role holds only basic logging rights instead of AdministratorAccess.
# Baseline weakness: PassRole on an admin role plus permission to create and invoke functions.
#
# Lambda is denied by an organization policy in the lab account, so this can only be verified at
# the policy level (attacks/verify_hardened.sh uses the IAM policy simulator), not by running it.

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

resource "aws_iam_role" "s2_lambda_exec" {
  name               = "${var.name_prefix}-s2-lambda-exec"
  assume_role_policy = data.aws_iam_policy_document.lambda_trust.json

  tags = { Scenario = "S2" }
}

resource "aws_iam_role_policy_attachment" "s2_lambda_exec" {
  role       = aws_iam_role.s2_lambda_exec.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# Functions are deployed by a pipeline, not by this role, so it may only look at and invoke them.
data "aws_iam_policy_document" "s2_start" {
  statement {
    sid     = "InspectAndInvokeLambda"
    actions = ["lambda:GetFunction", "lambda:InvokeFunction"]
    resources = [
      "arn:aws:lambda:${var.region}:${data.aws_caller_identity.current.account_id}:function:*"
    ]
  }

  statement {
    sid       = "ReadOwnRole"
    actions   = ["iam:GetRole"]
    resources = [aws_iam_role.s2_start.arn]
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
