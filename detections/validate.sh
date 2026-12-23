#!/usr/bin/env bash
# validate.sh — Run all Sigma rules against their event fixtures and report results.
#
# Prerequisites:
#   1. Run  bash detections/pull_events.sh  first to populate detections/fixtures/
#   2. pip install pyyaml  (if not already installed)
#
# Usage (from repo root):
#   bash detections/validate.sh
#
# Exit code: 0 if all attack fixtures matched AND no clean-traffic false positives.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SIGMA_DIR="$SCRIPT_DIR/sigma"
FIXTURES_DIR="$SCRIPT_DIR/fixtures"
MATCHER="$SCRIPT_DIR/sigma_match.py"
ALLOWLIST="$SCRIPT_DIR/allowlist.yml"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

pass=0
fail=0
skip=0

# Preflight: the matcher needs pyyaml in whichever python3 is active (e.g. your .venv).
if ! python3 -c "import yaml" 2>/dev/null; then
    echo "pyyaml is not installed for $(command -v python3)."
    echo "Run:  pip install pyyaml   (then re-run this script)"
    exit 2
fi

check() {
    local label="$1"
    local rule="$2"
    local fixture="$3"
    local expect_match="$4"   # "yes" or "no"
    local caller="${5:-}"     # optional: attack role the matched event must come from
    local extra=()
    # With an expected attack caller, also apply the allowlist and require NO unrelated matches: the
    # rule must catch the attack and stay quiet about the lab's own admin activity.
    [[ -n "$caller" ]] && extra=(--expect-caller "$caller" --allowlist "$ALLOWLIST" --max-other 0)

    if [[ ! -f "$fixture" ]]; then
        printf "${YELLOW}[SKIP]${NC}  %-55s (fixture not found — run pull_events.sh)\n" "$label"
        (( skip++ )) || true
        return
    fi

    output=$(python3 "$MATCHER" "$rule" "$fixture" --quiet "${extra[@]+"${extra[@]}"}" 2>&1)
    exit_code=$?

    if [[ $exit_code -eq 2 ]]; then
        printf "${RED}[ERROR]${NC} %-55s matcher error\n" "$label"
        echo "         $output"
        (( fail++ )) || true
    elif [[ $exit_code -eq 3 ]]; then
        printf "${RED}[FAIL]${NC}  %-55s DETECTED, BUT TOO NOISY\n" "$label"
        echo "$output" | sed -n '2,3p'
        (( fail++ )) || true
    elif [[ "$expect_match" == "yes" && $exit_code -eq 0 ]]; then
        printf "${GREEN}[PASS]${NC}  %-55s MATCHED (expected)\n" "$label"
        echo "$output" | sed -n '2p'
        (( pass++ )) || true
    elif [[ "$expect_match" == "no" && $exit_code -ne 0 ]]; then
        printf "${GREEN}[PASS]${NC}  %-55s NO MATCH (expected, no false positive)\n" "$label"
        (( pass++ )) || true
    elif [[ "$expect_match" == "yes" && $exit_code -ne 0 ]]; then
        printf "${RED}[FAIL]${NC}  %-55s DID NOT MATCH (expected a match)\n" "$label"
        echo "         $output"
        (( fail++ )) || true
    else
        printf "${RED}[FAIL]${NC}  %-55s MATCHED (unexpected false positive)\n" "$label"
        echo "         $output"
        (( fail++ )) || true
    fi
}

echo ""
echo "========================================"
echo "  Cloud Attack-Path Lab — Sigma Rules   "
echo "========================================"
echo ""
printf "${BOLD}Attack fixtures (rule must match an event FROM the attack role, with no unrelated noise after the allowlist)${NC}\n"
echo "----------------------------------------------------------------"

check "S1  CreatePolicyVersion (self-modify)" \
    "$SIGMA_DIR/s1_create_policy_version.yml" \
    "$FIXTURES_DIR/s1_events.json" \
    "yes" "lab-s1-start"

check "S3  UpdateAssumeRolePolicy (trust rewrite)" \
    "$SIGMA_DIR/s3_update_trust_policy.yml" \
    "$FIXTURES_DIR/s3_events.json" \
    "yes" "lab-s3-start"

check "S4  AttachRolePolicy AdministratorAccess" \
    "$SIGMA_DIR/s4_attach_admin_policy.yml" \
    "$FIXTURES_DIR/s4_events.json" \
    "yes" "lab-s4-start"

check "S5  AssumeRole chain (role-from-role)" \
    "$SIGMA_DIR/s5_role_chain.yml" \
    "$FIXTURES_DIR/s5_events.json" \
    "yes" "lab-s5-"

check "S6  CreateAccessKey for another user" \
    "$SIGMA_DIR/s6_create_access_key.yml" \
    "$FIXTURES_DIR/s6_events.json" \
    "yes" "lab-s6-start"

echo ""
printf "${BOLD}Clean-traffic baseline (no rule may match)${NC}\n"
echo "-------------------------------------------"

for rule_file in "$SIGMA_DIR"/*.yml; do
    rule_name=$(basename "$rule_file" .yml)
    check "clean vs $rule_name" \
        "$rule_file" \
        "$FIXTURES_DIR/clean_traffic.json" \
        "no"
done

echo ""
echo "========================================"
printf "  ${GREEN}PASS: %d${NC}  ${RED}FAIL: %d${NC}  ${YELLOW}SKIP: %d${NC}\n" $pass $fail $skip
echo "========================================"
echo ""

if [[ $fail -gt 0 ]]; then
    echo "Some checks failed. See output above."
    exit 1
elif [[ $skip -gt 0 ]]; then
    echo "Some fixtures are missing. Run  bash detections/pull_events.sh  first."
    exit 0
else
    echo "All checks passed."
    exit 0
fi
