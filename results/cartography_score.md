# Cartography score

Tool: Cartography (built-in rules identity_administration_privileges and policy_administration_privileges; IAM data only)

| ID | Technique | Predicted before running | Flagged | Found (flagged for the key action) | Rule(s) |
|---|---|---|---|---|---|
| S1 | iam:CreatePolicyVersion on its own policy | found | yes | found | identity_administration_privileges, policy_administration_privileges |
| S2 | iam:PassRole + Lambda create/invoke | missed | no | **missed** | - |
| S3 | iam:UpdateAssumeRolePolicy on an admin role | found | yes | found | identity_administration_privileges |
| S4 | iam:AttachRolePolicy on its own role | found | yes | found | identity_administration_privileges, policy_administration_privileges |
| S5 | two-hop sts:AssumeRole chain | missed | no | **missed** | - |
| S6 | iam:CreateAccessKey on an admin user | found | yes | found | identity_administration_privileges |

- Found 4 of 6 scenarios whose IAM configuration is vulnerable.
- Found 4 of 5 when scenarios known to be unexploitable in this account are left out.
- Predictions: all matched the result.
- Other principals flagged (8, listed for triage, not scored): AWSManagedAccountManagementAccessRole, AWSManagedAdvancedFeaturesActivationRole, AccountFullAccessRole, lab-operator, lab-s2-lambda-admin, lab-s3-admin, lab-s5-admin, lab-s6-admin

## Hardened stack (principals named `lab-hard-*`)

- Control, is the hardened stack in the graph: **pass**. the graph holds 11 hardened principals, 6 start roles with policy statements.
- No hardened principal is flagged. Because the control passed, the hardened roles were in the graph and held none of the risky actions.
