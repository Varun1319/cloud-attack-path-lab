# Before and after

One AWS lab account, one run of each step, 2026-12-23. Baseline is `terraform/baseline/`, hardened is
`terraform/hardened/`. Every cell below was observed, not assumed; the notes say how.

| ID | Technique | Baseline: exploited by hand | Found by PMapper | Found by Cartography | Detected by Sigma (real CloudTrail events) | Flagged by the Rego gate on the baseline plan | Hardened: escalation step blocked (real account) | Rego blocks it being put back |
|---|---|---|---|---|---|---|---|---|
| S1 | Policy edits itself (`CreatePolicyVersion`) | Yes | **No** | Yes | Yes | Yes | Yes, `AccessDenied` | Yes |
| S2 | `PassRole` + Lambda | **No** (organization policy denies Lambda) | **No** | **No** | Not applicable (cannot be run, so no events) | Yes | Policy level only: simulator says deny | Yes |
| S3 | Rewrite a role's trust policy | Yes | Yes | Yes | Yes | Yes | Yes, `AccessDenied` | Yes |
| S4 | Role attaches a policy to itself | Yes | **No** | Yes | Yes | Yes | Yes, `AccessDenied` | Yes |
| S5 | Two-hop role chain | Yes | Yes | **No** | Yes, from the second hop | Only indirectly (flags `AdministratorAccess` on the end role) | Yes, hop 1 and the direct shortcut both denied; hop 2 still works | Only indirectly, same reason |
| S6 | `CreateAccessKey` on an admin user | Yes | Yes | Yes | Yes | Yes | Yes, `AccessDenied` | Yes |

## Totals

| | Result |
|---|---|
| Attacks that worked on the baseline | 5 of 6 (S2 blocked by an organization policy) |
| PMapper | 3 of 6 found, 3 of 5 excluding S2. Missed S1 and S4, where a role or policy changes its own permissions |
| Cartography (built-in IAM rules) | 4 of 6 found, 4 of 5 excluding S2. Found S1, S3, S4, S6; missed S2 and S5. All six predictions, written before the run, matched. Strong where PMapper was weak (S1, S4), blind where PMapper was strong (S5). See `results/cartography_score.md` |
| Sigma detection | 5 of 5 executable attacks detected, 10/10 checks (5 attacks, 5 clean-traffic baselines) |
| Rego gate on the baseline | 10 violations, covering all 6 patterns (S5 indirectly) |
| Hardened stack, real re-attack | 14 of 14 checks passed: 5 escalation steps denied, each preceded by a control proving the session was valid, S5's second hop still working, and S2 denied by the policy simulator |
| Hardened stack, PMapper | No `lab-hard-*` principal can escalate; freshness control passed (35 of 35 principals). Raw output shows the `s5-mid` to `s5-target` edge and no `s5-start` to `s5-mid` edge. See `results/pmapper_score_after.md` |
| Hardened stack, Cartography | No `lab-hard-*` principal flagged; control passed (11 hardened principals and 6 start roles with policy statements in the graph). See `results/cartography_score.md` |
| Hardened stack, Rego gate | 0 violations, and all 7 re-introduced weaknesses blocked |

## How each column was measured

- **Exploited by hand:** `attacks/` scripts against the real account, each reverted afterwards.
  Details in `scenarios/GROUND_TRUTH.md`.
- **PMapper:** `results/pmapper_score.md`.
- **Cartography:** `analysis/run_cartography.sh`, IAM data only, its two shipped rules `identity_administration_privileges` and `policy_administration_privileges`; scored in `results/cartography_score.md`. A scenario counts as found only if its start role is flagged for that scenario's key action.
- **Sigma:** `detections/validate.sh` on events pulled from CloudTrail Event History. A match counts
  only if it came from the attack's own role. Details in `detections/RESULTS.md`.
- **Rego gate:** `policy/run_tests.sh`, on Terraform plans built offline with no AWS credentials.
- **Hardened re-attack:** `attacks/verify_hardened.sh`. A denial counts only after a control shows the
  role's session works, and only an `AccessDenied` counts. Details in `docs/HARDENED.md`.

## What this does not show

- **One account, one run, one version of each tool.** A first data point, not a benchmark.
- **PMapper's clean result on the hardened stack is weak evidence.** It reported no escalating
  `lab-hard-*` principal, with a freshness control passed (35 of 35 principals in the graph). But PMapper
  missed S1 and S4 on the baseline and could not search the services the organization denies (so it cannot
  see S2), so its silence says little about exactly those patterns. `verify_hardened.sh` shows the six
  specific steps are denied; neither proves there are no other paths.
- **Cartography's predictions were not blind.** I wrote them by reading the two rules' queries before the run, so they test whether I read the rules correctly, not whether an unknown tool finds a path. Cartography also flagged 8 other principals (AWS-managed roles, `lab-operator`, and the baseline admin targets), which were not scored. It saw IAM data only, so like PMapper it cannot see S2's service-side path.
- **I wrote both the attacks and the fixes.** The denial checks test the exact primitives each fix
  removed. That shows the fixes work, not that the lab covers every way IAM can be abused.
- **The hardened targets are also read-only.** Removing standing `AdministratorAccess` from them was
  part of the hardening (the Rego gate forbids it), so "cannot reach an administrator" is partly true
  by construction. The primitive denials are the real test.
- **The Sigma rules are tuned for this account only.** Apart from S1, each fired on legitimate admin
  activity (account setup, Terraform, a revert script). An allowlist of those principals removed all of
  it on the real events with every attack still detected, but an allowlisted principal is invisible, so an
  attacker who steals `lab-operator` produces no alert. Routine admin work beyond what the lab happened to
  do was measured once with a small benign script (policy rotation, trust rewrite, read-only attach,
  access key for a scratch user, role chain): results matched what I predicted, with S5 still a false
  positive on any role-to-role chain. That script covers only the calls the rules look at, so it is not
  evidence about a real admin team's traffic.
- **Detection comes after the fact.** The rules report an escalation once it has happened; only the
  Rego gate prevents the change from being deployed.
- **The Rego gate checks actions, not reachability.** It catches S5 only because the end of the chain
  is an administrator; a chain ending in a non-admin role would pass.
- **CI has one green run, not a track record.** The workflow (Rego gate plus Sigma tests) passed on its
  first GitHub run on 2026-12-23. Its actions follow major-version tags rather than commit SHAs.
- **S2 is verified only at the policy level.** Lambda is denied in this account, so the attack and the
  fix could not be run for real.
