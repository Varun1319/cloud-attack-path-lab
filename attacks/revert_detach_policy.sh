#!/usr/bin/env bash
# Detach a managed policy from a role. Generic: used to revert S4 (and reusable for anything
# similar later). Safe to run even if the policy isn't attached; AWS just reports NoSuchEntity.
#
# Usage: attacks/revert_detach_policy.sh <role-name> <policy-arn>
set -uo pipefail

role=${1:?usage: revert_detach_policy.sh <role-name> <policy-arn>}
policy_arn=${2:?usage: revert_detach_policy.sh <role-name> <policy-arn>}

echo "Detaching $policy_arn from $role ..."
if aws iam detach-role-policy --role-name "$role" --policy-arn "$policy_arn" 2>/tmp/revert_detach_err; then
  echo "ok: detached."
else
  echo "note: $(tail -1 /tmp/revert_detach_err)"
  echo "(this is fine if it was already detached)"
fi
rm -f /tmp/revert_detach_err

echo "Policies now attached to $role:"
aws iam list-attached-role-policies --role-name "$role" --query 'AttachedPolicies[].PolicyArn' --output text
