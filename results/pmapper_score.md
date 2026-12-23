# PMapper score

Tool: PMapper 1.1.5, patched for Python 3.10+ and a denied iam:GetLoginProfile (analysis/patch_pmapper.py); graph limited to us-east-1; no stored Organizations data, so service control policies are ignored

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

Single run on 2026-12-23. PMapper also reported lab-s5-mid (the middle hop) as escalating, which is correct and is now recorded in the ground truth. It additionally flagged role lab-s2-lambda-admin as an administrator role that Lambda functions can use, but it did not report lab-s2-start as able to reach it.
