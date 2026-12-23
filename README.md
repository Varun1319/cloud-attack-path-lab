# Cloud Attack-Path Lab

[![policy](https://github.com/Varun1319/cloud-attack-path-lab/actions/workflows/policy.yml/badge.svg)](https://github.com/Varun1319/cloud-attack-path-lab/actions/workflows/policy.yml)

An AWS security project that finds, detects and prevents IAM privilege-escalation paths, and measures
how well each step works against a real account.

## What I built

I built a deliberately vulnerable AWS account with six known IAM privilege-escalation paths, then worked
through the full security loop on it:

1. **Attack it.** Exploited five of the six paths against a real account with repeatable scripts. The sixth
   (Lambda) is blocked in my account by an organization policy.
2. **Find the paths with existing tools.** Scored PMapper and Cartography against ground truth I wrote
   before running either one.
3. **Detect the attacks.** Wrote Sigma rules and a matcher that catch all five attacks in real CloudTrail events.
4. **Prevent them.** Wrote OPA/Rego policies that check the Terraform plan in GitHub Actions and block the
   risky patterns before they are deployed.
5. **Fix and re-attack.** Built a hardened version of the account and attacked it again.

```mermaid
flowchart LR
    A[Vulnerable AWS account<br/>Terraform, 6 scenarios] --> B[Attack<br/>5 exploited]
    A --> C[Find<br/>PMapper, Cartography]
    B --> D[Detect<br/>Sigma on CloudTrail]
    A --> E[Prevent<br/>Rego gate in CI]
    D --> F[Hardened account]
    E --> F
    F --> G[Re-attack<br/>14 of 14 denied]
```

## Results

| ID | Escalation path | Exploited | PMapper | Cartography | Sigma | Rego gate | Hardened re-attack |
|---|---|---|---|---|---|---|---|
| S1 | A policy edits itself (`CreatePolicyVersion`) | Yes | Missed | Found | Detected | Flagged | Denied |
| S2 | `PassRole` + Lambda | No (org policy) | Missed | Missed | n/a | Flagged | Denied (policy simulator) |
| S3 | Rewrite another role's trust policy | Yes | Found | Found | Detected | Flagged | Denied |
| S4 | A role attaches a policy to itself | Yes | Missed | Found | Detected | Flagged | Denied |
| S5 | Two-hop role chain | Yes | Found | Missed | Detected | Indirectly | Denied |
| S6 | `CreateAccessKey` on an admin user | Yes | Found | Found | Detected | Flagged | Denied |
| | **Total** | **5 of 6** | **3 of 6** | **4 of 6** | **5 of 5** | **10 violations** | **14 of 14 checks** |

The Rego gate raises 10 violations on the vulnerable config and 0 on the hardened one, and blocks all 7
weaknesses I re-introduced into the hardened config to test it.

## What I learned

- **My own gate had a hole, and testing it found it.** The first version of the Rego gate passed 4 of the 6
  re-introduced weaknesses. A policy written inline that mentions a resource created in the same plan is
  unknown until apply, so the gate saw no actions and said nothing. It now fails closed on any policy it
  cannot read, and the test stays in CI. A clean result means little until you have shown the check can fail.
- **The two scanners miss different things.** Cartography finds the "change my own permissions" paths (S1, S4)
  that PMapper misses, and PMapper finds the role chain (S5) that Cartography misses. Neither sees the Lambda path.
- **Alert tuning has a cost.** An allowlist of admin principals cut unrelated alerts on three rules from 5, 4
  and 1 to 0 with every attack still detected, but an allowlisted principal is invisible, so a stolen admin
  credential would raise no alert. A test pins that behavior.
- **Every result has a control.** A denial counts only after a control shows the session works, and a "found
  nothing" result counts only after proving the hardened roles were in the data. This caught several of my own
  bugs.

## Limits

This is one lab account, one run, and one version of each tool, so it is a first data point and not a benchmark.
I wrote both the attacks and the fixes, so the re-attack shows the fixes work, not that no other path exists.
The Sigma rules are tuned to this account, and detection reports an attack after it happens; only the Rego gate
prevents a deployment. The full list is in [results/before_after.md](results/before_after.md).

## Built with

AWS IAM and CloudTrail, Terraform, Sigma, OPA/Rego, GitHub Actions, PMapper, Cartography (Neo4j), Python, Bash.

## Repository

| Path | Contents |
|---|---|
| `terraform/baseline/` | The vulnerable account |
| `terraform/hardened/` | The same account after the fixes ([notes](docs/HARDENED.md)) |
| `scenarios/` | The six escalation paths, written before any tool was tested |
| `attacks/` | Attack scripts, the hardened re-attack, and a benign-activity generator |
| `detections/` | Sigma rules, matcher, allowlist, and detection results |
| `policy/` | Rego guardrails, plan fixtures, and the re-introduced-weakness tests |
| `analysis/` | Scoring scripts for PMapper and Cartography |
| `results/` | The generated tables, including [before and after](results/before_after.md) |
| `docs/` | [Setup](docs/SETUP.md), [detailed results](docs/RESULTS.md), [extra runs](docs/EXTRA_RUNS.md) |

## Run it yourself

This creates intentionally insecure resources. Use a dedicated AWS account that holds nothing real, only attack
an account you own, set a billing alert first, and destroy the lab when you finish. Start with
[docs/SETUP.md](docs/SETUP.md). The policy and detection tests run without AWS credentials (they need
`opa`, `terraform` and `pyyaml` installed):

```bash
policy/run_tests.sh --regenerate
python3 -m unittest discover -s detections/tests -v
python3 -m unittest discover -s analysis -v
```

## License

MIT, see [LICENSE](LICENSE).
