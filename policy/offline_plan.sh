#!/usr/bin/env bash
# Produce a Terraform plan as JSON WITHOUT any AWS credentials, so policies can run in CI and on a
# laptop without touching an account.
#
# Usage: policy/offline_plan.sh <terraform dir> <output.json>
#
# How it works: it copies only the *.tf files (never terraform.tfvars or state) into a temp dir,
# swaps the one account lookup for a fixed fake ID, points the AWS provider at fake credentials
# with every network check skipped, and runs `terraform plan`. IAM resources and
# aws_iam_policy_document are planned locally, so nothing is sent to AWS.
#
# Limits: a config that reads other live data sources will fail here, and values that depend on
# real resources stay "known after apply", exactly as in a real plan.
set -euo pipefail

src=${1:?usage: offline_plan.sh <terraform dir> <output.json>}
out=${2:?usage: offline_plan.sh <terraform dir> <output.json>}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cp "$src"/*.tf "$work"/
sed -i.bak '/^data "aws_caller_identity" "current" {}$/d' "$work"/*.tf
sed -i.bak 's/data\.aws_caller_identity\.current\.account_id/"123456789012"/g' "$work"/*.tf
rm -f "$work"/*.bak

cat >"$work/offline_override.tf" <<'EOF'
provider "aws" {
  region                      = "us-east-1"
  access_key                  = "fake"
  secret_key                  = "fake"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}
EOF

export TF_IN_AUTOMATION=1
export AWS_ACCESS_KEY_ID=fake
export AWS_SECRET_ACCESS_KEY=fake
# TF_VAR_ values for variables a config does not declare are ignored.
export TF_VAR_operator_arn="arn:aws:iam::123456789012:user/lab-operator"
export TF_VAR_enable_cloudtrail=false

(
  cd "$work"
  terraform init -input=false >/dev/null
  terraform plan -input=false -out=plan.bin >/dev/null
  terraform show -json plan.bin
) >"$out"

echo "wrote $out"
