output "account_id" {
  value = data.aws_caller_identity.current.account_id
}

output "start_roles" {
  description = "Low-privilege roles that attacks/verify_hardened.sh assumes."
  value = {
    S1 = aws_iam_role.s1_start.arn
    S2 = aws_iam_role.s2_start.arn
    S3 = aws_iam_role.s3_start.arn
    S4 = aws_iam_role.s4_start.arn
    S5 = aws_iam_role.s5_start.arn
    S6 = aws_iam_role.s6_start.arn
  }
}
