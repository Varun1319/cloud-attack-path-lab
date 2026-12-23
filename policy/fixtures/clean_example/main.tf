# A deliberately safe configuration. The guardrails must produce ZERO violations for it.
# Used only to generate policy/fixtures/plan_clean.json.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

data "aws_iam_policy_document" "readonly" {
  statement {
    sid       = "ReadOnly"
    actions   = ["s3:GetObject", "iam:GetPolicy", "iam:ListPolicyVersions"]
    resources = ["*"]
  }
}

data "aws_iam_policy_document" "trust" {
  statement {
    sid     = "LambdaAssume"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_policy" "readonly" {
  name   = "clean-readonly"
  policy = data.aws_iam_policy_document.readonly.json
}

resource "aws_iam_role" "reader" {
  name               = "clean-reader"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

resource "aws_iam_role_policy_attachment" "reader" {
  role       = aws_iam_role.reader.name
  policy_arn = aws_iam_policy.readonly.arn
}
