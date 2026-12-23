# Optional runs: PMapper on the hardened stack, Cartography, benign-activity test

Each of these needs your AWS account, so each is a script you run. All three are written, tested against
synthetic data, and dry-run against a fake AWS CLI. **Status:** #1 (PMapper on the hardened stack) has been
run on the real account, 2026-12-23, and passed, and so have #2 (Cartography) and #3 (benign-activity test), each of which matched its pre-registered prediction.

Run them as `lab-operator` from the repo root. None changes the baseline or hardened stacks.

## 1. PMapper against the hardened stack (about 10 minutes)

```bash
source .venv/bin/activate          # the venv with the patched PMapper
analysis/run_pmapper.sh
```

It rebuilds the graph, saves the output under `results/raw/` (git-ignored), and writes
`results/pmapper_score_after.md`.

**What it answers:** does an independent tool find any escalation path from a `lab-hard-*` principal?

**The control.** PMapper only reports principals that can escalate, so "no hardened role is listed" is
worthless if the graph was built before the hardened roles existed. The script compares the graph's
principal count with the account's real count, and the scorer refuses to call the hardened stack clean
unless they match. A stale graph prints "no hardened claim is made" and exits non-zero.

**Real result, 2026-12-23: pass.** The control passed (graph of 35 principals = the account's 32 roles + 3
users). No `lab-hard-*` principal appears in PMapper's escalation output. The baseline principals that
escalate (`lab-s3-start`, `lab-s5-mid`, `lab-s5-start`, `lab-s6-start`) still do, so the tool was working.
As a further check that the hardened roles were in the graph: PMapper found the edge
`lab-hard-s5-mid -> lab-hard-s5-target` and **no** edge from `lab-hard-s5-start` to `lab-hard-s5-mid`,
which matches where the chain was cut. Limits: PMapper logged "Unable to search" for services denied by
the organization (Lambda, CloudFormation, CodeBuild, SNS, SQS, KMS, Secrets Manager and others), so it
cannot see S2 or any service-side path. It also missed S1 and S4 on the baseline, so a clean result from it
is weak evidence for exactly those two patterns; `verify_hardened.sh` is the check that covers them.

## 2. Cartography's built-in IAM rules (needs Docker; about 15 minutes)

```bash
analysis/run_cartography.sh
```

It creates its own venv (so it cannot disturb PMapper's), starts a Neo4j container, syncs **only IAM data**
(read-only calls; it does not touch EC2, S3 or Lambda, which this account's organization policies deny),
runs Cartography's two shipped rules, and writes `results/cartography_score.md`. Stop the database after:
`docker rm -f cartography-neo4j`. The Neo4j container has authentication off; it is for a throwaway
account, so do not leave it running.

**Why this is a fair comparison.** I wrote no queries of my own. The two rules
(`identity_administration_privileges`, `policy_administration_privileges`) are scored exactly as Cartography
ships them, so the result measures the tool.

**How a scenario is scored.** Found only if the start role is flagged *for the scenario's key action*
(`key_action` in `scenarios/ground_truth.json`). Being flagged for something unrelated does not count.

**Predictions, written before running** from reading the rules' Cypher: it finds S1, S3, S4 and S6, and
misses S2 (`iam:PassRole` matches none of the rules' action prefixes) and S5 (a role chain is
`sts:AssumeRole`, which neither rule examines). If true, Cartography is strong exactly where PMapper was
weak (S1, S4) and blind where PMapper was strong (S5). The scorer prints the prediction next to the result
and names any that were wrong.

**The control.** The rules only list matches, so an empty hardened result needs proof that the sync loaded
the hardened roles *and their policies*. `analysis/cartography_control.py` asks the graph directly.

**Real result, 2026-12-23: found 4 of 6, and every prediction matched.** Cartography 0.146.0, IAM data
only. Found S1, S3, S4, S6; missed S2 and S5, as predicted. A scenario counts as found only when its start
role is flagged for that scenario's key action. The control passed (11 hardened principals and 6 hardened
start roles with policy statements in the graph), so the hardened result is real: no `lab-hard-*` principal
was flagged. It also flagged 8 other principals (AWS-managed roles, `lab-operator` and the baseline admin
targets), which are listed for triage and not scored. It is the mirror image of PMapper: it finds the
"change my own permissions" paths (S1, S4) that PMapper missed, and misses the role chain (S5) that PMapper
found. Caveat: I wrote the predictions by reading the rules' queries first, so they check my reading of the
rules, not an unknown tool. The first attempt failed on two problems unrelated to Cartography: a missing
Docker credential helper on the PATH, and a bug in my script (`grep -q` under `pipefail` raised SIGPIPE and
reported an existing rule as missing). Both are fixed or documented above.

## 3. Benign-activity false-positive test (about 20 minutes, mostly waiting)

```bash
attacks/benign_activity.sh         # creates and deletes lab-benign-* scratch resources
# wait about 10 minutes: CloudTrail Event History can lag by up to ~15
detections/validate_benign.sh
```

**What it answers:** do the Sigma rules stay quiet on routine admin work, measured on real CloudTrail
events instead of my synthetic ones?

**Expected result**, written before the run (table at the top of `attacks/benign_activity.sh`):

| Rule | Raw | After allowlist | Why |
|---|---|---|---|
| S1 | 1 | 0 | only the version made default fires; the operator is allowlisted |
| S3 | 1 | 0 | any trust rewrite fires; the operator is allowlisted |
| S4 | 0 | 0 | `ReadOnlyAccess` is not `AdministratorAccess` |
| S5 | 1 | **1** | a harmless role-to-role chain looks like the attack; an allowlist cannot fix it |
| S6 | 0 | 0 | the caller was an IAM user, not an assumed role |

**Real result, 2026-12-23: all five rows matched the prediction exactly.** The presence check found all 7
expected successful events (2 `CreatePolicyVersion`, 1 `UpdateAssumeRolePolicy`, 1 `AttachRolePolicy`,
1 `CreateAccessKey`, 2 `AssumeRole`) among 1043 pulled. Raw and allowlisted match counts were S1 1 to 0,
S3 1 to 0, S4 0 to 0, S5 1 to 1, S6 0 to 0. The first validator attempt, run a few minutes after the
script, stopped at the presence check with only 2 of the 7 events visible (Event History lag); the second
attempt, about 25 minutes later, had them all. Caveats: one run of one small script, written by the same
person who wrote the rules and the predictions, so it shows the tuned rules behave as expected on that
traffic, not that they are quiet on a real admin team's work. S5 stays a false positive on any role-to-role
chain.

The S5 row is a deliberate known false positive. The validator checks that the expected benign events are
actually present *before* it reports anything, so an empty pull cannot pass for free, and it counts only
successful events so retries during IAM propagation cannot change the numbers.

## Recording the results

Paste each script's output back and I will record the real numbers, including any prediction that was wrong.
