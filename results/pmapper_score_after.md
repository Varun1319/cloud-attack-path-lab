# PMapper score

Tool: PMapper 1.1.5 (patched), baseline and hardened stacks both deployed

| ID | Technique | PMapper reports it | Exploitable in lab account |
|---|---|---|---|
| S1 | iam:CreatePolicyVersion on its own policy | **missed** | yes |
| S2 | iam:PassRole + Lambda create/invoke | **missed** | no |
| S3 | iam:UpdateAssumeRolePolicy on an admin role | found | yes |
| S4 | iam:AttachRolePolicy on its own role | **missed** | yes |
| S5 | two-hop sts:AssumeRole chain | found | yes |
| S6 | iam:CreateAccessKey on an admin user | found | yes |

- Found 3 of 6 scenarios whose IAM configuration is vulnerable.
- Found 3 of 5 when scenarios known to be unexploitable in this account are left out.
- No unexpected escalating principals.

## Hardened stack (principals named `lab-hard-*`)

- Control, is the graph fresh: **pass**. graph has 35 principals, the same as the account.
- No hardened principal can escalate. Because the control passed, this means the hardened roles were in the graph and PMapper found nothing, not that they were missing.
