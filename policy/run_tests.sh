#!/usr/bin/env bash
# Run every guardrail check. Needs `opa` on PATH; `terraform` too when using --regenerate.
#
#   policy/run_tests.sh               unit tests + the committed plan fixtures
#   policy/run_tests.sh --regenerate  also rebuild the fixtures from the Terraform first
#
# Exit status is non-zero if any check fails.
set -euo pipefail
cd "$(dirname "$0")/.."

regen=0
[ "${1:-}" = "--regenerate" ] && regen=1

command -v opa >/dev/null || { echo "opa not found on PATH" >&2; exit 2; }

# Number of distinct violation messages for a plan JSON file.
count_denies() {
  opa eval -f json -d policy/rego -i "$1" 'data.lab.guardrails.deny[msg]' |
    python3 -I -c '
import json, sys
d = json.load(sys.stdin)
print(len({b["expressions"][0]["value"] for b in d.get("result", [])}))
'
}

fail=0

echo "== 1. syntax and unit tests =="
opa check --strict policy/rego
opa test policy/rego

if [ "$regen" = 1 ]; then
  command -v terraform >/dev/null || { echo "terraform not found on PATH" >&2; exit 2; }
  echo "== regenerating plan fixtures offline =="
  policy/offline_plan.sh terraform/baseline policy/fixtures/plan_baseline.json
  policy/offline_plan.sh policy/fixtures/clean_example policy/fixtures/plan_clean.json
fi

echo "== 2. the vulnerable baseline must be flagged =="
n=$(count_denies policy/fixtures/plan_baseline.json)
if [ "$n" -ge 1 ]; then
  echo "ok: $n violations on the baseline plan"
else
  echo "FAIL: the baseline plan produced no violations" >&2
  fail=1
fi

echo "== 3. the clean example must pass =="
n=$(count_denies policy/fixtures/plan_clean.json)
if [ "$n" -eq 0 ]; then
  echo "ok: 0 violations on the clean plan"
else
  echo "FAIL: the clean plan produced $n violations" >&2
  fail=1
fi

echo "== 4. hardened configuration gate =="
if ls terraform/hardened/*.tf >/dev/null 2>&1; then
  command -v terraform >/dev/null || { echo "terraform not found on PATH" >&2; exit 2; }
  tmp=$(mktemp)
  trap 'rm -f "$tmp"' EXIT
  policy/offline_plan.sh terraform/hardened "$tmp"
  n=$(count_denies "$tmp")
  if [ "$n" -eq 0 ]; then
    echo "ok: 0 violations on terraform/hardened"
  else
    echo "FAIL: terraform/hardened has $n violations" >&2
    opa eval -f raw -d policy/rego -i "$tmp" 'data.lab.guardrails.deny[msg]' >&2 || true
    fail=1
  fi
else
  echo "skipped: terraform/hardened has no .tf files yet"
fi

echo "== 5. re-introducing each weakness into the hardened config must be blocked =="
# A clean hardened plan only proves something if the gate can see a violation there. Each file in
# policy/fixtures/mutations/ adds one weakness back to a copy of terraform/hardened; the gate must
# flag every one, or a clean result above could just mean the gate is blind to that pattern.
if ls terraform/hardened/*.tf >/dev/null 2>&1; then
  command -v terraform >/dev/null || { echo "terraform not found on PATH" >&2; exit 2; }
  for m in policy/fixtures/mutations/*.tf; do
    name=$(basename "$m" .tf)
    dir=$(mktemp -d)
    cp terraform/hardened/*.tf "$dir"/
    cp "$m" "$dir"/
    mplan="$dir/plan.json"
    if ! policy/offline_plan.sh "$dir" "$mplan" >/dev/null; then
      echo "FAIL: could not plan the mutation $name" >&2
      fail=1
      rm -rf "$dir"
      continue
    fi
    n=$(count_denies "$mplan")
    if [ "$n" -ge 1 ]; then
      echo "ok: blocked $name ($n violation(s))"
    else
      echo "FAIL: the gate did NOT block $name" >&2
      fail=1
    fi
    rm -rf "$dir"
  done
else
  echo "skipped: terraform/hardened has no .tf files yet"
fi

exit "$fail"
