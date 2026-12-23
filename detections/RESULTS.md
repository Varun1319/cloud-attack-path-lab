# Detection Results

Sigma rules are in `detections/sigma/`.  
Matcher is `detections/sigma_match.py` (pure Python, no SIEM required).  
Validation script: `detections/validate.sh`.

## How to reproduce

```bash
# 1. Pull real CloudTrail events from your account (90-day history, free tier)
bash detections/pull_events.sh

# 2. Run all rules against attack fixtures and the clean-traffic baseline
bash detections/validate.sh
```

## Rule inventory

| File | Scenario | Trigger event | Level |
|------|----------|---------------|-------|
| `s1_create_policy_version.yml` | S1 — policy self-modify | `CreatePolicyVersion` with `setAsDefault=true` | High |
| `s3_update_trust_policy.yml`   | S3 — trust rewrite      | `UpdateAssumeRolePolicy`                       | High |
| `s4_attach_admin_policy.yml`   | S4 — self-attach admin  | `AttachRolePolicy` where policyArn contains `AdministratorAccess` | Critical |
| `s5_role_chain.yml`            | S5 — role chain         | `AssumeRole` where `userIdentity.type: AssumedRole` | Medium |
| `s6_create_access_key.yml`     | S6 — access key mint    | `CreateAccessKey` where `userIdentity.type: AssumedRole` | High |

## Synthetic-fixture test results (committed, no real account data)

These ran against the `detections/fixtures/clean_traffic.json` baseline (synthetic benign events)
and synthetic attack events matching the structure of real CloudTrail records.

| Check | Result |
|-------|--------|
| S1 rule fires on attack event | ✅ PASS |
| S3 rule fires on attack event | ✅ PASS |
| S4 rule fires on attack event | ✅ PASS |
| S5 rule fires on attack event | ✅ PASS |
| S6 rule fires on attack event | ✅ PASS |
| S1 rule — no false positive on clean traffic | ✅ PASS |
| S3 rule — no false positive on clean traffic | ✅ PASS |
| S4 rule — no false positive on clean traffic | ✅ PASS |
| S5 rule — no false positive on clean traffic | ✅ PASS |
| S6 rule — no false positive on clean traffic | ✅ PASS |

**10/10 synthetic checks passed.**

## Real-account results (2026-12-23)

Events pulled from CloudTrail Event History (`aws cloudtrail lookup-events`, no S3 or Athena
needed) after the attacks were run by hand. `validate.sh` requires a match to come from the
attack's own role, not just any matching event: **10/10 checks passed** (5 attack fixtures
detected, 5 clean-traffic checks with no false positive).

| Scenario | Events from the attack role | Other events the rule also matched |
|---|---|---|
| S1 | 2 (the attack ran twice) | 0 |
| S3 | 1 | 5: four from AWS's own managed-account roles during account creation, and 1 from `lab-operator` (my revert script) |
| S4 | 1 | 4: one from AWS account setup, three from Terraform attaching `AdministratorAccess` to the lab's admin roles |
| S5 | 1 (second hop, `lab-s5-start` to `lab-s5-mid`) | 1, which is the third hop (`lab-s5-mid` to `lab-s5-admin`) and is part of the attack |
| S6 | 1 | 1: an AWS-managed admin role creating the `lab-operator` access key when the account was set up |

### What the real data showed that the synthetic tests could not

- **Every rule except S1 fires on legitimate activity in this account.** The same API call is
  made by the attack and by administration (account setup, Terraform, my own revert script). No
  event field separates "attacker rewrote a trust policy" from "admin rewrote a trust policy".
  What separates them is who the caller is, so these rules need an allowlist of expected admin
  principals before they would be usable in production. This account has only a handful of
  principals, so the volume here understates the problem in a real account.
- **S5 is detected from the second hop, not the first.** The first hop is the IAM user assuming
  `lab-s5-start`, and the rule deliberately requires the caller to be an assumed role. The chain
  is caught only once a role assumes another role, so a one-hop escalation would not fire it.
- **S6 flagged a legitimate event.** A console-created key for `lab-operator` was made by an
  assumed role, which is exactly what the rule looks for. The current rule cannot tell that
  apart from the attack. Narrowing it by target user or allowlisting the caller is the fix.
- **Detection is after the fact.** All three IAM-write rules fire when the change is made, not
  before. They tell you an escalation happened; only the Rego gate (see the README) stops it.

## Allowlist tuning, measured on the same real events

`detections/allowlist.yml` names the principals expected to make these changes in this account
(`user/lab-operator`, and the two AWS account-management roles). `sigma_match.py --allowlist` suppresses
their matches; `validate.sh` now applies it and requires **zero unrelated matches** besides detecting the
attack.

| Scenario | Unrelated matches before | After the allowlist | Attack still detected |
|---|---|---|---|
| S1 | 0 | 0 | yes |
| S3 | 5 | **0** | yes |
| S4 | 4 | **0** | yes |
| S5 | 0 (the "1 other" was the attack's third hop) | 0 | yes, both hops |
| S6 | 1 | **0** | yes |

`validate.sh`: 10/10 on real events, with no noise left.

**The cost, which is the point of the next paragraph.** An allowlisted principal is invisible. If an
attacker steals `lab-operator`'s credentials and rewrites a trust policy, these rules produce no alert, and
`lab-operator` is exactly the principal an attacker would most want. The matcher reports when every match
came from an allowlisted principal, so that silence is not mistaken for "nothing happened", and a test
(`test_blind_spot_...`) keeps this behavior pinned. In a real account, pair an allowlist with a different
control on the allowlisted principals (MFA, short-lived credentials, alerts on where and when they are
used). Tuning removed the noise in this account; it did not make the rules safe to copy unchanged.

**Benign-activity test on real events, 2026-12-23.** `attacks/benign_activity.sh` did routine admin work on
scratch `lab-benign-*` resources (a policy rotation, a trust rewrite, a read-only policy attach, an access
key for a scratch user, a role chain) and removed it all. `detections/validate_benign.sh` found all 7
expected successful events and compared the rules against a prediction written beforehand. Every row
matched:

| Rule | Raw | After allowlist |
|---|---|---|
| S1 | 1 | 0 |
| S3 | 1 | 0 |
| S4 | 0 | 0 |
| S5 | 1 | 1 (known false positive: a harmless role-to-role chain, not fixable by allowlist) |
| S6 | 0 | 0 |

Limits: one small script, written by the author of the rules. It covers only the five calls the rules look
at, not the full range of what a real admin team does.

## Notes on each rule

**S1 (CreatePolicyVersion with setAsDefault):**  
Very high signal in a production account — legitimate rotation that also promotes the new
version as default is rare, and automation doing this should be allowlisted by role ARN.
No false positives on the synthetic clean baseline.

**S3 (UpdateAssumeRolePolicy):**  
Any trust-policy modification is worth alerting on. False positive rate depends on how
much IaC automation modifies trust policies in the account. In this lab account the event
is unambiguous: only the attack generates it.

**S4 (AttachRolePolicy + AdministratorAccess):**  
Highest severity. Attaching `AdministratorAccess` to a role should almost never happen
through automated or low-privilege paths. PMapper **missed** this scenario (a role changing
its own permissions), so this is a case where runtime detection catches what the graph tool
did not. On real data this rule also matched 4 unrelated events: Terraform attaching
`AdministratorAccess` to the lab's own admin roles when it built the account. That is the
expected false-positive source here, and it is why `validate.sh` requires the match to come
from the attack role (`lab-s4-start`).

**S5 (AssumeRole from an already-assumed role):**  
Medium severity because service-to-service role chains are common. This rule is most
useful scoped to a lab or high-privilege-role inventory. It fires on the second and third
hops of the lab-s5 chain, correctly identifying the cross-role escalation.  
*Finding:* PMapper detected this scenario too (S5 is in its output) — the detection rule
adds an independent runtime signal vs PMapper's static-analysis finding.

**S6 (CreateAccessKey from an assumed role):**  
High signal when tuned. The specific lab pattern — assumed role creating keys for a
*different* IAM user — is distinct from a user rotating their own keys. A production
refinement: add a condition that `requestParameters.userName` does not match the caller's
own username.
