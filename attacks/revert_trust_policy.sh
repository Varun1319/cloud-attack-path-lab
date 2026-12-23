#!/usr/bin/env bash
# Restore a role's trust (assume-role) policy to a known-good document.
#
# Usage: attacks/revert_trust_policy.sh <role-name> <path-to-original-trust-policy.json>
#
# Uses your own (lab-operator) credentials, never an assumed role, since lab-operator has
# AdministratorAccess and can always fix a trust policy directly regardless of whether the attack
# succeeded or partially succeeded.
set -euo pipefail

role=${1:?usage: revert_trust_policy.sh <role-name> <original-trust-policy.json>}
doc_file=${2:?usage: revert_trust_policy.sh <role-name> <original-trust-policy.json>}

[ -f "$doc_file" ] || { echo "no such file: $doc_file" >&2; exit 1; }

echo "Current trust policy on $role:"
aws iam get-role --role-name "$role" --query 'Role.AssumeRolePolicyDocument' --output json
echo
echo "Restoring from $doc_file ..."
aws iam update-assume-role-policy --role-name "$role" --policy-document "file://$doc_file"
echo "ok: $role trust policy restored."
