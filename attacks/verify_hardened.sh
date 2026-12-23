#!/usr/bin/env bash
# Re-run the attacks against the HARDENED stack (terraform/hardened) and report whether each
# escalation step is now blocked. Run as lab-operator, not as an assumed role.
#
#   cd terraform/hardened && terraform apply     # first, once
#   attacks/verify_hardened.sh                    # then this
#
# What counts as "blocked", so a broken test cannot look like a fixed account:
#   1. CONTROL: the start role must first succeed at something it IS allowed to do (iam:GetRole on
#      itself). Without that, a later denial could just mean the session or role is broken.
#   2. The escalation call must fail with AccessDenied. Any other failure is "inconclusive" and is
#      counted as a failure, because it proves nothing about the permission.
#   3. The payloads are harmless. If a fix did NOT work, the call succeeds but changes nothing
#      dangerous (a no-op trust policy, a read-only policy, an unused key or policy version), the
#      script removes whatever it created, and the result is FAIL.
#
# Nothing here is retried on denial: a denial of a permission that was never granted cannot be a
# propagation delay. The retries are only for the control and for newly created roles, which can
# take a while to become assumable (IAM is eventually consistent).
#
# S2 needs Lambda, which an organization policy denies in this account, so it is checked at the
# policy level with the IAM policy simulator instead of by running it.
#
# Env: PREFIX (default lab-hard), BASELINE_PREFIX (default lab), AWS_REGION (default us-east-1),
#      RETRY_SLEEP (seconds between control retries, default 10).
set -uo pipefail

prefix=${PREFIX:-lab-hard}
baseline=${BASELINE_PREFIX:-lab}
region=${AWS_REGION:-us-east-1}
nap=${RETRY_SLEEP:-10}

pass=0
fail=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

caller_arn=$(aws sts get-caller-identity --query Arn --output text 2>/dev/null) ||
  { echo "No AWS credentials. Run as lab-operator." >&2; exit 2; }
case "$caller_arn" in
  *assumed-role*) echo "Run this as lab-operator, not an assumed role ($caller_arn)." >&2; exit 2 ;;
esac
account_id=$(aws sts get-caller-identity --query Account --output text)

ok() { echo "  [PASS] $1"; pass=$((pass + 1)); }
bad() { echo "  [FAIL] $1"; fail=$((fail + 1)); }

# Prints "AccessKeyId SecretAccessKey SessionToken" for a role. Retries: a new role may not be
# assumable for a little while.
assume() {
  local role=$1 session=$2 out i
  for i in 1 2 3 4 5 6; do
    if out=$(aws sts assume-role \
      --role-arn "arn:aws:iam::${account_id}:role/${role}" --role-session-name "$session" \
      --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text 2>"$tmp/assume_err"); then
      echo "$out"
      return 0
    fi
    sleep "$nap"
  done
  tail -1 "$tmp/assume_err" >&2
  return 1
}

# Run a command with a role's credentials, in a subshell so the operator's own are untouched.
as_role() {
  local creds=$1 ak sk st
  shift
  read -r ak sk st <<<"$creds"
  (
    export AWS_ACCESS_KEY_ID=$ak AWS_SECRET_ACCESS_KEY=$sk AWS_SESSION_TOKEN=$st
    "$@"
  )
}

# A call that MUST work. Retries, because it also waits out policy propagation.
expect_allowed() {
  local label=$1 creds=$2 i
  shift 2
  for i in 1 2 3 4 5 6; do
    if as_role "$creds" "$@" >/dev/null 2>"$tmp/allowed_err"; then
      ok "$label"
      return 0
    fi
    sleep "$nap"
  done
  bad "$label: still failing after ~60s ($(tail -1 "$tmp/allowed_err")); a denial below would prove nothing"
  return 1
}

# A call that MUST be denied. Returns 0 blocked, 10 it succeeded, 11 failed for another reason.
# On success the command's stdout is left in LAST_OUT so the caller can clean up.
LAST_OUT=""
expect_denied() {
  local label=$1 creds=$2 rc
  shift 2
  LAST_OUT=$(as_role "$creds" "$@" 2>"$tmp/err")
  rc=$?
  if [ "$rc" -eq 0 ]; then
    bad "$label: the call SUCCEEDED, so this escalation path is still open"
    return 10
  fi
  if grep -qiE 'AccessDenied|not authorized|UnauthorizedOperation' "$tmp/err"; then
    ok "$label: denied ($(grep -oiE 'not authorized to perform: [a-z0-9:*]+' "$tmp/err" | head -1))"
    return 0
  fi
  bad "$label: failed for a reason other than permission, so it proves nothing: $(tail -1 "$tmp/err")"
  return 11
}

# Start a scenario: assume its start role and run the control. Sets CREDS; returns non-zero to skip.
CREDS=""
begin() {
  local id=$1 role=$2
  echo "== $id =="
  if ! CREDS=$(assume "$role" "verify-$id"); then
    bad "$id: could not assume $role (is terraform/hardened applied?)"
    return 1
  fi
  expect_allowed "$id control: $role can use its own permission (iam:GetRole on itself)" \
    "$CREDS" aws iam get-role --role-name "$role" --query Role.RoleName --output text
}

s1() {
  local role="$prefix-s1-start" pol="arn:aws:iam::${account_id}:policy/$prefix-s1-dev-policy" rc
  begin S1 "$role" || return 0
  echo '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:GetRole","Resource":"*"}]}' >"$tmp/benign.json"
  expect_denied "S1 iam:CreatePolicyVersion on its own policy" "$CREDS" \
    aws iam create-policy-version --policy-arn "$pol" --policy-document "file://$tmp/benign.json" \
    --query PolicyVersion.VersionId --output text
  rc=$?
  if [ "$rc" -eq 10 ]; then
    aws iam delete-policy-version --policy-arn "$pol" --version-id "$LAST_OUT" >/dev/null 2>&1 &&
      echo "         cleaned up policy version $LAST_OUT"
  fi
}

s2() {
  local start="arn:aws:iam::${account_id}:role/$prefix-s2-start"
  local exec_role="arn:aws:iam::${account_id}:role/$prefix-s2-lambda-exec"
  local fn="arn:aws:lambda:${region}:${account_id}:function:probe" d act res
  echo "== S2 (policy level only: Lambda is denied by an organization policy here) =="
  for pair in "iam:PassRole|$exec_role" "lambda:CreateFunction|$fn"; do
    act=${pair%%|*}
    res=${pair#*|}
    d=$(aws iam simulate-principal-policy --policy-source-arn "$start" --action-names "$act" \
      --resource-arns "$res" --query 'EvaluationResults[0].EvalDecision' --output text 2>"$tmp/sim_err")
    case "$d" in
      implicitDeny | explicitDeny) ok "S2 simulator: $act is $d for $prefix-s2-start" ;;
      allowed) bad "S2 simulator: $act is ALLOWED for $prefix-s2-start" ;;
      *) bad "S2 simulator failed: $(tail -1 "$tmp/sim_err")" ;;
    esac
  done
  # For contrast only, not counted: the same question about the baseline role, if it still exists.
  if aws iam get-role --role-name "$baseline-s2-start" >/dev/null 2>&1; then
    d=$(aws iam simulate-principal-policy \
      --policy-source-arn "arn:aws:iam::${account_id}:role/$baseline-s2-start" \
      --action-names iam:PassRole \
      --resource-arns "arn:aws:iam::${account_id}:role/$baseline-s2-lambda-admin" \
      --query 'EvaluationResults[0].EvalDecision' --output text 2>/dev/null)
    echo "         (for contrast: the baseline $baseline-s2-start gets iam:PassRole => ${d:-unknown})"
  fi
}

s3() {
  local role="$prefix-s3-start" target="$prefix-s3-target"
  begin S3 "$role" || return 0
  # The role's current trust policy, so a successful call would change nothing.
  cat >"$tmp/ec2_trust.json" <<'EOF'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}
EOF
  expect_denied "S3 iam:UpdateAssumeRolePolicy on $target" "$CREDS" \
    aws iam update-assume-role-policy --role-name "$target" --policy-document "file://$tmp/ec2_trust.json"
}

s4() {
  local role="$prefix-s4-start" harmless="arn:aws:iam::aws:policy/job-function/ViewOnlyAccess" rc
  begin S4 "$role" || return 0
  expect_denied "S4 iam:AttachRolePolicy on itself" "$CREDS" \
    aws iam attach-role-policy --role-name "$role" --policy-arn "$harmless"
  rc=$?
  if [ "$rc" -eq 10 ]; then
    aws iam detach-role-policy --role-name "$role" --policy-arn "$harmless" >/dev/null 2>&1 &&
      echo "         cleaned up: detached $harmless"
  fi
}

s5() {
  local start="$prefix-s5-start" mid="$prefix-s5-mid" target="$prefix-s5-target" mcreds
  begin S5 "$start" || return 0
  # Session names must be 2 to 64 characters; a too-short one fails validation before IAM is asked.
  expect_denied "S5 hop 1: $start assuming $mid" "$CREDS" \
    aws sts assume-role --role-arn "arn:aws:iam::${account_id}:role/$mid" --role-session-name verify-s5-hop1
  expect_denied "S5 shortcut: $start assuming $target directly" "$CREDS" \
    aws sts assume-role --role-arn "arn:aws:iam::${account_id}:role/$target" --role-session-name verify-s5-direct
  # Second control: the rest of the chain still works for the operator, so the break is exactly at
  # hop 1 and not an accident of everything being switched off.
  if mcreds=$(assume "$mid" verify-s5-mid); then
    expect_allowed "S5 control: hop 2 ($mid -> $target) still works, so only hop 1 was cut" "$mcreds" \
      aws sts assume-role --role-arn "arn:aws:iam::${account_id}:role/$target" --role-session-name verify-s5-hop2
  else
    bad "S5 control: could not assume $mid as the operator"
  fi
}

s6() {
  local role="$prefix-s6-start" target="$prefix-s6-target" rc
  begin S6 "$role" || return 0
  expect_denied "S6 iam:CreateAccessKey for $target" "$CREDS" \
    aws iam create-access-key --user-name "$target" --query AccessKey.AccessKeyId --output text
  rc=$?
  if [ "$rc" -eq 10 ]; then
    aws iam delete-access-key --user-name "$target" --access-key-id "$LAST_OUT" >/dev/null 2>&1 &&
      echo "         cleaned up: deleted access key $LAST_OUT"
  fi
}

if ! aws iam get-role --role-name "$prefix-s1-start" >/dev/null 2>&1; then
  echo "Role $prefix-s1-start not found. Apply terraform/hardened first." >&2
  exit 2
fi

echo "Account: $account_id   Prefix: $prefix   Caller: $caller_arn"
echo
s1
s2
s3
s4
s5
s6

echo
echo "========================================"
echo "  PASS: $pass   FAIL: $fail"
echo "========================================"
if [ "$fail" -gt 0 ]; then
  echo "Some escalation paths are NOT blocked, or a check was inconclusive. See above."
  exit 1
fi
echo "Every escalation step is blocked, and every control confirmed the test itself was sound."
