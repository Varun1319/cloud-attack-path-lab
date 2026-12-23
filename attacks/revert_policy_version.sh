#!/usr/bin/env bash
# Revert a policy an attack script modified back to the version Terraform manages.
#
# Usage: attacks/revert_policy_version.sh <policy-name>
#
# IAM keeps at most 5 versions per customer-managed policy. An attack script that runs more than a
# few times without reverting will hit "LimitExceeded" on CreatePolicyVersion. This script sets the
# oldest non-default version back as default, then deletes every version it didn't just restore,
# which both reverts the escalation and frees up version slots.
#
# Uses your own (lab-operator) credentials, never an assumed role.
set -euo pipefail

name=${1:?usage: revert_policy_version.sh <policy-name>}
account_id=$(aws sts get-caller-identity --query Account --output text)
arn="arn:aws:iam::${account_id}:policy/${name}"

versions=$(aws iam list-policy-versions --policy-arn "$arn" \
  --query 'sort_by(Versions, &CreateDate)[].[VersionId,IsDefaultVersion]' --output text)
echo "Versions of $name, oldest first:"
echo "$versions"

oldest=$(echo "$versions" | head -1 | cut -f1)
[ -n "$oldest" ] || { echo "no versions found" >&2; exit 1; }

echo "Restoring oldest version ($oldest) as default..."
aws iam set-default-policy-version --policy-arn "$arn" --version-id "$oldest"

echo "Deleting every other version..."
echo "$versions" | cut -f1 | while read -r v; do
  if [ "$v" != "$oldest" ]; then
    aws iam delete-policy-version --policy-arn "$arn" --version-id "$v" && echo "  deleted $v"
  fi
done

echo "ok: $name now has only its original version ($oldest), set as default."
