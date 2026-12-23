#!/usr/bin/env bash
# Delete every access key on a user. Generic: used to revert S6. Deletes ALL keys on the named
# user, so only point it at a lab user that is meant to have none outside of an attack run.
#
# Usage: attacks/revert_delete_access_keys.sh <user-name>
set -uo pipefail

user=${1:?usage: revert_delete_access_keys.sh <user-name>}

keys=$(aws iam list-access-keys --user-name "$user" --query 'AccessKeyMetadata[].AccessKeyId' --output text)
if [ -z "$keys" ]; then
  echo "ok: $user already has no access keys."
  exit 0
fi

echo "Deleting access key(s) for $user: $keys"
for k in $keys; do
  if aws iam delete-access-key --user-name "$user" --access-key-id "$k"; then
    echo "  deleted $k"
  else
    echo "  FAILED to delete $k -- delete it by hand in the IAM console"
  fi
done
echo "ok: $user now has $(aws iam list-access-keys --user-name "$user" --query 'length(AccessKeyMetadata)' --output text) access key(s)."
