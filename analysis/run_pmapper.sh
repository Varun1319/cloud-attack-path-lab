#!/usr/bin/env bash
# Re-run PMapper against the account (baseline AND hardened stacks together) and score it.
# Run from the repo root as lab-operator, with the venv that has the patched PMapper:
#
#   source .venv/bin/activate        # or set PMAPPER=.venv/bin/pmapper
#   analysis/run_pmapper.sh
#
# Why it rebuilds the graph every time: PMapper only REPORTS principals that can escalate, so "no
# hardened role is listed" proves nothing if the graph was built before the hardened roles existed.
# After building, the script compares the graph's principal count with the account's real count and
# the scorer refuses to call the hardened stack clean unless they match.
set -euo pipefail

pmapper=${PMAPPER:-pmapper}
prefix=${HARDENED_PREFIX:-lab-hard-}
raw=results/raw

command -v "$pmapper" >/dev/null || { echo "pmapper not found. Activate the venv or set PMAPPER=path." >&2; exit 2; }
mkdir -p "$raw"

arn=$(aws sts get-caller-identity --query Arn --output text)
case "$arn" in *assumed-role*) echo "Run as lab-operator, not an assumed role ($arn)." >&2; exit 2 ;; esac

echo "== 1. rebuild the PMapper graph (IAM is global; one region is enough) =="
"$pmapper" graph create --include-regions us-east-1

echo "== 2. save the graph summary and the privilege-escalation query =="
"$pmapper" graph display >"$raw/pmapper_graph_after.txt"
"$pmapper" query -s 'preset privesc *' >"$raw/pmapper_privesc_after.txt"

echo "== 3. count the account's real principals for the control =="
roles=$(aws iam list-roles --query 'length(Roles)' --output text)
users=$(aws iam list-users --query 'length(Users)' --output text)
expect=$((roles + users))
echo "account has $roles roles + $users users = $expect principals"

echo "== 4. score =="
set +e
python3 analysis/score_pmapper.py "$raw/pmapper_privesc_after.txt" \
  --out results/pmapper_score_after.md \
  --tool "PMapper 1.1.5 (patched), baseline and hardened stacks both deployed" \
  --hardened-prefix "$prefix" \
  --graph-display "$raw/pmapper_graph_after.txt" \
  --expect-nodes "$expect"
rc=$?
set -e

echo
sed -n '/^## Hardened stack/,$p' results/pmapper_score_after.md
echo
case $rc in
  0) echo "PASS: the control passed and no hardened principal can escalate." ;;
  *) echo "NOT CLEAN: see above (an escalating hardened principal, or the control did not pass)." ;;
esac
exit $rc
