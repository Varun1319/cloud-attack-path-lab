data "aws_caller_identity" "current" {}

# Every vulnerable "start" role trusts the operator, so the attack begins from temporary
# credentials obtained with `aws sts assume-role`. No access keys are created or stored in state.
data "aws_iam_policy_document" "operator_trust" {
  statement {
    sid     = "OperatorAssume"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [var.operator_arn]
    }
  }
}
