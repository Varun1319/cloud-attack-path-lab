# Cloud Attack-Path Lab

[![policy](https://github.com/Varun1319/cloud-attack-path-lab/actions/workflows/policy.yml/badge.svg)](https://github.com/Varun1319/cloud-attack-path-lab/actions/workflows/policy.yml)

Find, detect, and prevent IAM privilege-escalation paths in AWS, with measured results.

> Status: 5 of 6 scenarios (S1, S3, S4, S5, S6) are confirmed exploitable by hand against a real
> lab account; S2 is confirmed NOT exploitable there, because Lambda is denied by an organization
> policy. PMapper and Cartography have been scored. Sigma detection rules detect all 5 exploitable attacks in real
> CloudTrail events from the lab account. A hardened stack was applied to the same account and
> re-attacked: every escalation step is now denied (14 of 14 checks). The Rego gate passes the hardened
> config and blocks all 7 re-introduced weaknesses. The CI workflow (both jobs) passed on its first
> GitHub run. Sigma allowlist tuning is done and measured on real events. Written but NOT yet run against
> PMapper on the hardened stack found no escalating principal, a benign-activity test on real CloudTrail
> events matched its prediction, and Cartography's built-in IAM rules found 4 of 6 scenarios (docs/EXTRA_RUNS.md). See [results/before_after.md](results/before_after.md).

## License

MIT, see [LICENSE](LICENSE). The code is for use on accounts you own; see Safety below.

## What this project does

1. **Builds** a deliberately vulnerable AWS account with documented IAM escalation paths
   (`terraform/baseline/`, `scenarios/GROUND_TRUTH.md`).
2. **Finds** the paths with existing tools (PMapper, Cartography) and scores each against ground truth.
3. **Attacks** the account with repeatable scripts and detects the attacks from CloudTrail with Sigma rules.
4. **Prevents** the same weak patterns at pull-request time with Rego policies on the Terraform plan.
5. **Re-runs** everything on the hardened configuration and reports before/after.

## Safety

This repo creates intentionally insecure cloud resources. Use a dedicated AWS account that holds
nothing real, only attack your own account, set a billing alert first, and destroy the lab when
you finish a session. Start with [docs/SETUP.md](docs/SETUP.md).

## Layout

| Path | Purpose |
|---|---|
| `terraform/baseline/` | The vulnerable account and the CloudTrail trail |
| `terraform/hardened/` | The same account after fixes; see [docs/HARDENED.md](docs/HARDENED.md) |
| `scenarios/GROUND_TRUTH.md` | Every escalation path, written before any tool is tested |
| `docs/` | Setup guide and the Athena table definition |
| `attacks/` | Attack scripts, the hardened re-attack, and a benign-activity generator |
| `detections/` | Sigma rules, Python matcher, event-pulling script, test results |
| `policy/` | Rego guardrails, plan fixtures, and the re-introduced-weakness mutations |
| `analysis/`, `results/` | Scoring scripts and the tables they generate (later phase) |

## Roadmap

- [x] Phase 0: repo, CloudTrail trail, setup guide
- [x] Phase 1: S1 to S6 written (all IAM-only except S2, which uses Lambda and is blocked here)
- [x] Phase 2: PMapper (3 of 6) and Cartography (4 of 6) scored against ground truth.
- [x] Phase 3: attack scripts for S1, S3, S4, S5, S6 written and confirmed exploitable against a
      real account; S2 confirmed blocked by an organization policy. A benign-activity generator
      was added later.
- [x] Phase 4: Sigma rules for all 5 exploitable scenarios, with a small Python matcher. 10/10
      checks pass on synthetic fixtures and 10/10 on real CloudTrail events from the lab account.
      Allowlist tuning and a benign-activity test were done afterwards (below).
- [x] Phase 5: `terraform/hardened/` applied to the lab account and re-attacked with
      `attacks/verify_hardened.sh`, 14 of 14 checks passed. The Rego gate passes it with 0 violations
      and blocks all 7 re-introduced weaknesses (24 unit tests). The GitHub Actions workflow runs the
      gate and the Sigma tests on every push; its first run, on 2026-12-23, was green.
- [x] Phase 6: before/after table in [results/before_after.md](results/before_after.md)
- [x] Sigma allowlist tuning: unrelated matches on real events went from 5, 4 and 1 (S3, S4, S6) to 0, with
      every attack still detected. The cost is a blind spot on allowlisted principals; see
      [detections/RESULTS.md](detections/RESULTS.md).
- [x] PMapper on the hardened stack: run on the real account, no hardened principal escalates (control passed).
- [x] Benign-activity test on real CloudTrail events: matched the pre-registered prediction on all five
      rules (S5 remains a known false positive on any role-to-role chain). See
      [detections/RESULTS.md](detections/RESULTS.md).
- [x] Cartography's built-in IAM rules run on the real account: found 4 of 6 scenarios, and every
      prediction written in advance matched. See [results/cartography_score.md](results/cartography_score.md)
      and [docs/EXTRA_RUNS.md](docs/EXTRA_RUNS.md).

## Results

### Exploitability, confirmed by hand, 2026-12-23

| ID | Technique | Exploitable here | Notable finding |
|---|---|---|---|
| S1 | Policy edits itself (`CreatePolicyVersion`) | Yes | First proof attempt denied, succeeded ~10s later (IAM eventual consistency) |
| S2 | `PassRole` + Lambda | **No** | Lambda is denied by an organization policy in this account |
| S3 | Rewrite another role's trust policy | Yes | Settled a disputed point: the trust-policy rewrite alone was sufficient, no separate `sts:AssumeRole` grant needed, in this same-account case |
| S4 | Role attaches a policy to itself | Yes | Same propagation delay as S1 |
| S5 | Two-hop role chain | Yes | Confirmed the direct jump is denied (the chain is genuinely required); the only scenario needing **no** retry, since it changes nothing in IAM |
| S6 | `CreateAccessKey` on an admin user | Yes | First attempt failed with `InvalidClientTokenId` (the key itself, not a permission, hadn't propagated) |

Full detail and exact commands: [scenarios/GROUND_TRUTH.md](scenarios/GROUND_TRUTH.md). Every
attack was reverted immediately after proving the result; see `attacks/`.

### Path-finding tools vs. ground truth

One run on 2026-12-23. Full table and caveats: [results/pmapper_score.md](results/pmapper_score.md).

| Tool | Scenarios found | Notes |
|---|---|---|
| PMapper 1.1.5 (patched to run) | 3 of 6 (3 of 5 excluding S2, which cannot run in this account) | Found S3, S5, S6. Missed S1 and S4 (a policy or role changing its own permissions) and S2 (Lambda). No unexpected findings. |
| Cartography 0.146.0, built-in IAM rules | 4 of 6 (4 of 5 excluding S2) | Found S1, S3, S4, S6. Missed S2 (Lambda) and S5 (`sts:AssumeRole` is not examined). Also flagged 8 other principals, which were not scored. |

PMapper was also run against the hardened stack: no `lab-hard-*` principal can escalate, and a control
confirmed the graph held all 35 of the account's principals. That is weak evidence on its own, since PMapper
missed S1 and S4 on the baseline and cannot search the services the organization denies. Cartography's
rules also flagged no hardened principal, after a control showed the hardened roles and their policies were in
the graph. The two tools are complementary: Cartography found S1 and S4 and missed S5, PMapper the reverse.
I wrote Cartography's predictions by reading its rules before the run, so they check my reading of the
rules, not an unknown tool. One run, one tool version, one account, so treat this as a first data point and
not as a benchmark.

### Sigma detection rules

One rule per exploitable scenario. Rules are in `detections/sigma/`; the matcher is
`detections/sigma_match.py`; the validation script is `detections/validate.sh`.

| Scenario | Rule trigger | Level | Synthetic test |
|---|---|---|---|
| S1 — policy self-modify | `CreatePolicyVersion` with `setAsDefault: true` | High | ✅ fires / ✅ no FP |
| S3 — trust policy rewrite | `UpdateAssumeRolePolicy` | High | ✅ fires / ✅ no FP |
| S4 — self-attach admin | `AttachRolePolicy` where policyArn contains `AdministratorAccess` | Critical | ✅ fires / ✅ no FP |
| S5 — role chain | `AssumeRole` where `userIdentity.type: AssumedRole` | Medium | ✅ fires / ✅ no FP |
| S6 — access key mint | `CreateAccessKey` where `userIdentity.type: AssumedRole` | High | ✅ fires / ✅ no FP |

Tested two ways. Synthetic fixtures are committed and reproducible without AWS credentials. Real
CloudTrail events from the lab account (pulled with `detections/pull_events.sh`, kept out of git
because they hold the account ID) were also checked on 2026-12-23: all 5 rules detected their
attack from the attack role's own events, 10/10 checks. The detail is in
[detections/RESULTS.md](detections/RESULTS.md). The main finding there: apart from S1, every rule also
fires on legitimate admin activity (account setup, Terraform, a revert script), so none of them is
production-ready without an allowlist of expected admin principals.

**Key observation:** S1 and S4 were missed by PMapper (the graph tool found only 3 of 5
testable scenarios). Both are caught by their Sigma rules, since the rules fire on the write
*event* rather than reasoning about the resulting permission graph. This illustrates the
complementary roles of static-analysis tooling (find paths before they are exploited) and
runtime detection (catch them if they are).

### Prevention: the Rego gate on the Terraform plan

Run on 2026-12-23 with `policy/run_tests.sh --regenerate` (no AWS credentials needed), locally and then
in GitHub Actions, where the `guardrails` and `detections` jobs both passed on the first run.

| Check | Result |
|---|---|
| Unit tests | 24 pass |
| Vulnerable baseline plan | Flagged, 10 violations |
| Known-safe example plan | 0 violations |
| `terraform/hardened` plan | 0 violations |
| Each of the 6 weaknesses put back into the hardened config, plus one unreadable inline policy | All 7 blocked |

**The mutation test caught a real hole in my own gate.** The first version blocked only 2 of the 6
re-introduced weaknesses. A policy written as inline `jsonencode(...)` that mentions the ARN of a role
created in the same plan is unknown until apply, so its actions are not in the plan, and the gate
passed it silently. The hardened config's clean result would have meant little. The gate now fails
closed on any policy it cannot read, and the test that found the hole is kept in CI. Limit that
remains: the gate checks actions, not role-chain reachability, so it catches S5 only because the end
of the chain is an administrator.

### Hardened stack, re-attacked

The hardened stack ([docs/HARDENED.md](docs/HARDENED.md)) was applied to the lab account next to the
baseline and attacked with `attacks/verify_hardened.sh` on 2026-12-23: **14 of 14 checks passed**.
Each of S1, S3, S4, S5 and S6 had its escalation step denied with `AccessDenied`, only after a control
proved the role's session worked. S5's second hop was shown still working, so the chain was cut at
exactly the first hop. S2 was checked with the policy simulator, since Lambda cannot run in this account.
The first run of this script reported 3 failures that were my own bug (one-letter session names,
rejected by AWS before any permission check). The script refused to count them as "blocked", which is
the behavior it was written for.

### Before and after

The full table, with how each column was measured and what it does not show, is in
[results/before_after.md](results/before_after.md).

| | Baseline | Hardened |
|---|---|---|
| Escalation paths that work (by hand / re-attack) | 5 of 6 | 0 of 5 executable, S2 denied at the policy level |
| Found by PMapper | 3 of 6 | 0 escalating hardened principals (graph control passed, 35 of 35) |
| Found by Cartography | 4 of 6 | 0 hardened principals flagged (control passed) |
| Detected by Sigma | 5 of 5 | not applicable (nothing to detect) |
| Rego gate violations | 10 | 0, and all 7 re-introduced weaknesses blocked |
