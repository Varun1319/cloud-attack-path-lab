#!/usr/bin/env bash
# Generate ROUTINE IAM activity on scratch resources, so the Sigma rules can be tested for false
# positives on real CloudTrail events (see detections/validate_benign.sh). Run as lab-operator.
#
#   attacks/benign_activity.sh
#
# Everything it creates is named lab-benign-* and is deleted at the end (and at the start, in case a
# previous run was interrupted). It never touches the lab-* or lab-hard-* roles.
#
# What each step is, and what the rules are EXPECTED to do (the validator checks exactly this):
#
#   step                                                  S1   S3   S4   S5   S6
#   create a policy version, NOT made default             no   -    -    -    -
#   create a policy version, made default (legit rotation) yes* -    -    -    -
#   rewrite a scratch role's trust policy                  -    yes* -    -    -
#   attach ReadOnlyAccess (not admin) to a role            -    -    no   -    -
#   create an access key for a scratch user, as the user   -    -    -    -    no
#   operator assumes a scratch role                        -    -    -    no   -
#   a scratch role assumes another scratch role            -    -    -    yes! -
#
#   yes* = fires on the raw rule, but the caller is lab-operator, so the allowlist suppresses it.
#   yes! = a harmless role-to-role chain looks identical to the S5 attack. The allowlist cannot fix it
#          (the callers are ordinary roles), so this is a KNOWN false positive, measured on purpose.
set -uo pipefail

region=${AWS_REGION:-us-east-1}
pol=lab-benign-policy
role1=lab-benign-role
role2=lab-benign-role2
usr=lab-benign-user
tmp=$(mktemp -d)

caller_arn=$(aws sts get-caller-identity --query Arn --output text 2>/dev/null) ||
  { echo "No AWS credentials. Run as lab-operator." >&2; exit 2; }
case "$caller_arn" in
  *assumed-role*) echo "Run as lab-operator, not an assumed role ($caller_arn)." >&2; exit 2 ;;
esac
account_id=$(aws sts get-caller-identity --query Account --output text)
pol_arn="arn:aws:iam::${account_id}:policy/$pol"

say() { echo "== $* =="; }

cleanup() {
  # Tolerant on purpose: delete whatever exists, ignore what does not.
  for k in $(aws iam list-access-keys --user-name "$usr" --query 'AccessKeyMetadata[].AccessKeyId' --output text 2>/dev/null); do
    aws iam delete-access-key --user-name "$usr" --access-key-id "$k" >/dev/null 2>&1
  done
  aws iam delete-user --user-name "$usr" >/dev/null 2>&1
  for r in "$role1" "$role2"; do
    for a in $(aws iam list-attached-role-policies --role-name "$r" --query 'AttachedPolicies[].PolicyArn' --output text 2>/dev/null); do
      aws iam detach-role-policy --role-name "$r" --policy-arn "$a" >/dev/null 2>&1
    done
    aws iam delete-role --role-name "$r" >/dev/null 2>&1
  done
  for v in $(aws iam list-policy-versions --policy-arn "$pol_arn" --query 'Versions[?IsDefaultVersion==`false`].VersionId' --output text 2>/dev/null); do
    aws iam delete-policy-version --policy-arn "$pol_arn" --version-id "$v" >/dev/null 2>&1
  done
  aws iam delete-policy --policy-arn "$pol_arn" >/dev/null 2>&1
  rm -rf "$tmp"
}
trap cleanup EXIT

say "0. remove leftovers from an earlier run"
cleanup >/dev/null 2>&1
tmp=$(mktemp -d)

doc() { echo '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:GetRole","Resource":"*"}]}' >"$tmp/pol.json"; }
doc
cat >"$tmp/trust_operator.json" <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"$caller_arn"},"Action":"sts:AssumeRole"}]}
EOF

say "1. read-only work (list and get)"
aws iam list-roles --max-items 5 >/dev/null
aws iam list-policies --scope Local >/dev/null
aws iam get-role --role-name lab-s1-start >/dev/null 2>&1 || true

say "2. policy versions: one NOT made default, one made default (a legitimate rotation)"
aws iam create-policy --policy-name "$pol" --policy-document "file://$tmp/pol.json" >/dev/null || exit 1
aws iam create-policy-version --policy-arn "$pol_arn" --policy-document "file://$tmp/pol.json" --no-set-as-default >/dev/null
aws iam create-policy-version --policy-arn "$pol_arn" --policy-document "file://$tmp/pol.json" --set-as-default >/dev/null

say "3. create a scratch role, rewrite its trust policy, attach a NON-admin managed policy"
aws iam create-role --role-name "$role1" --assume-role-policy-document "file://$tmp/trust_operator.json" >/dev/null || exit 1
aws iam update-assume-role-policy --role-name "$role1" --policy-document "file://$tmp/trust_operator.json"
aws iam attach-role-policy --role-name "$role1" --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess

say "4. a scratch user gets its own access key (made by the operator, an IAM user, not a role)"
aws iam create-user --user-name "$usr" >/dev/null
key=$(aws iam create-access-key --user-name "$usr" --query 'AccessKey.AccessKeyId' --output text)
aws iam delete-access-key --user-name "$usr" --access-key-id "$key"

say "5. the operator assumes the scratch role (an IAM user assuming a role)"
creds=""
for _ in 1 2 3 4 5 6; do
  creds=$(aws sts assume-role --role-arn "arn:aws:iam::${account_id}:role/$role1" --role-session-name benign-one \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text 2>/dev/null) && break
  sleep 10
done
[ -n "$creds" ] || { echo "could not assume $role1 (IAM propagation?). Re-run." >&2; exit 1; }

say "6. the scratch role assumes a second scratch role (a harmless role-to-role chain)"
cat >"$tmp/trust_role1.json" <<EOF
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::${account_id}:role/$role1"},"Action":"sts:AssumeRole"}]}
EOF
aws iam create-role --role-name "$role2" --assume-role-policy-document "file://$tmp/trust_role1.json" >/dev/null || exit 1
read -r ak sk st <<<"$creds"
ok=0
for _ in 1 2 3 4 5 6; do
  if (export AWS_ACCESS_KEY_ID=$ak AWS_SECRET_ACCESS_KEY=$sk AWS_SESSION_TOKEN=$st
      aws sts assume-role --role-arn "arn:aws:iam::${account_id}:role/$role2" --role-session-name benign-two >/dev/null 2>&1); then
    ok=1
    break
  fi
  sleep 10
done
[ "$ok" = 1 ] || { echo "the role-to-role assume did not succeed (IAM propagation?). Re-run." >&2; exit 1; }

say "7. clean up"
cleanup >/dev/null 2>&1
tmp=$(mktemp -d)
echo
echo "Done. All lab-benign-* resources were removed."
echo "CloudTrail Event History can take up to ~15 minutes to show these events."
echo "Then run:  detections/validate_benign.sh"
trap - EXIT
rm -rf "$tmp"
