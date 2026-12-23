# Regression mutation for S5: gives the end of the chain AdministratorAccess again.
# The gate has no model of trust relationships, so it cannot see the chain itself; it catches S5
# only because the final role is an administrator. A re-opened chain with a NON-admin end is not
# caught, and that limit is stated in policy/rego/guardrails.rego.
resource "aws_iam_role_policy_attachment" "mutation_s5" {
  role       = aws_iam_role.s5_target.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
