#!/usr/bin/env bash
# Run Cartography's built-in IAM rules against the lab account and score them.
# Run from the repo root as lab-operator. Needs Docker (for Neo4j) and Python 3.10+.
#
#   analysis/run_cartography.sh
#
# What it does:
#   1. creates its own venv (.venv-cartography), so Cartography's dependencies cannot clash with the
#      patched PMapper in .venv
#   2. starts a local Neo4j container (no auth, bound to this machine only is NOT enforced by Docker's
#      default publish, so stop it when you are done: `docker rm -f cartography-neo4j`)
#   3. syncs ONLY IAM data from the account (read-only API calls; EC2, S3, Lambda etc. are not touched,
#      which matters because organization policies in this account deny some of them)
#   4. runs the two shipped IAM rules and scores them
#
# Nothing here writes to AWS.
set -euo pipefail

venv=${CARTOGRAPHY_VENV:-.venv-cartography}
name=cartography-neo4j
raw=results/raw
prefix=${HARDENED_PREFIX:-lab-hard-}

command -v docker >/dev/null || { echo "Docker is required for Neo4j (https://docs.docker.com/desktop/)." >&2; exit 2; }
docker info >/dev/null 2>&1 || { echo "Docker is installed but not running. Start Docker Desktop first." >&2; exit 2; }
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' ||
  { echo "Python 3.10+ is required for Cartography (found $(python3 --version))." >&2; exit 2; }

arn=$(aws sts get-caller-identity --query Arn --output text)
case "$arn" in *assumed-role*) echo "Run as lab-operator, not an assumed role ($arn)." >&2; exit 2 ;; esac
mkdir -p "$raw"

echo "== 1. Cartography in its own venv =="
[ -d "$venv" ] || python3 -m venv "$venv"
"$venv/bin/pip" install --quiet --upgrade pip
"$venv/bin/pip" install --quiet cartography
"$venv/bin/pip" show cartography | sed -n '1,2p'

echo "== 2. Neo4j =="
if ! docker ps --format '{{.Names}}' | grep -qx "$name"; then
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -d --name "$name" -p 7474:7474 -p 7687:7687 -v cartography-neo4j-data:/data \
    --env=NEO4J_AUTH=none neo4j:5-community >/dev/null
fi
printf 'waiting for Neo4j'
for _ in $(seq 1 60); do
  docker exec "$name" cypher-shell "RETURN 1" >/dev/null 2>&1 && break
  printf '.'
  sleep 3
done
echo
docker exec "$name" cypher-shell "RETURN 1" >/dev/null 2>&1 || { echo "Neo4j did not come up. See: docker logs $name" >&2; exit 1; }

echo "== 3. sync IAM data from the account =="
"$venv/bin/cartography" --neo4j-uri bolt://localhost:7687 --selected-modules aws \
  --aws-requested-syncs iam --aws-regions us-east-1

echo "== 4. run the shipped rules =="
rules=$("$venv/bin/cartography-rules" list 2>/dev/null | tr -d '\033' || true)
for r in identity_administration_privileges policy_administration_privileges; do
  # A here-string, not `echo | grep -q`: with pipefail, grep -q exits at the first match, echo gets SIGPIPE,
  # and the pipeline reports failure even though the rule is there. (This bit the first real run.)
  grep -q "$r" <<<"$rules" || { echo "Rule $r is not in this Cartography version. Available:" >&2; grep -E '^\S' <<<"$rules" >&2; exit 1; }
done
"$venv/bin/cartography-rules" run identity_administration_privileges --output json \
  >"$raw/cartography_identity.json" 2>"$raw/cartography_rules.log"
"$venv/bin/cartography-rules" run policy_administration_privileges --output json \
  >"$raw/cartography_policy.json" 2>>"$raw/cartography_rules.log"

echo "== 5. control: did the graph load the hardened roles and their policies? =="
"$venv/bin/python" analysis/cartography_control.py >"$raw/cartography_control.json"
cat "$raw/cartography_control.json"

echo "== 6. score =="
set +e
python3 analysis/score_cartography.py "$raw/cartography_identity.json" "$raw/cartography_policy.json" \
  --control "$raw/cartography_control.json" --hardened-prefix "$prefix" --out results/cartography_score.md
rc=$?
set -e
echo
cat results/cartography_score.md
echo
echo "Stop Neo4j when done:  docker rm -f $name"
exit $rc
