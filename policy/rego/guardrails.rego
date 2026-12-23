package lab.guardrails

# Guardrails that run on a Terraform plan in JSON form (`terraform show -json`).
# Each `deny` message names the plan address and the escalation pattern it matches.
#
# What this can and cannot see:
#   - It checks the ACTIONS a policy allows. Resources can be unknown at plan time, so rules do
#     not depend on them, which also means a tightly scoped grant is still flagged.
#   - It has no model of role chains or trust relationships. S5 (a two-hop chain) is caught only
#     because its final role carries AdministratorAccess (rule 4), not because the chain is understood.
#   - It reads aws_iam_policy_document data sources and inline JSON in aws_iam_policy,
#     aws_iam_role_policy, aws_iam_user_policy and aws_iam_group_policy.
#   - It FAILS CLOSED on a policy it cannot read (rule 5). An inline jsonencode(...) that mentions
#     the ARN of a resource created in the same plan is unknown until apply, so its text is not in
#     the plan; without rule 5 such a policy passed silently, and 4 of the 6 re-introduced S1-S6
#     weaknesses in policy/fixtures/mutations/ went through. Build policies with
#     aws_iam_policy_document, whose statements the plan does expose.

import rego.v1

# Actions that let a principal raise its own privileges. Keys are lowercase.
escalation_actions := {
	"iam:createpolicyversion": "rewrites a policy that may be attached to the caller (S1 pattern)",
	"iam:setdefaultpolicyversion": "switches a policy to a more permissive version",
	"iam:attachrolepolicy": "attaches any managed policy to a role (S4 pattern)",
	"iam:attachuserpolicy": "attaches any managed policy to a user",
	"iam:attachgrouppolicy": "attaches any managed policy to a group",
	"iam:putrolepolicy": "writes an inline policy on a role",
	"iam:putuserpolicy": "writes an inline policy on a user",
	"iam:putgrouppolicy": "writes an inline policy on a group",
	"iam:updateassumerolepolicy": "rewrites who may assume a role (S3 pattern)",
	"iam:createaccesskey": "creates access keys for a user, so the caller can act as that user (S6 pattern)",
}

# ---- helpers -------------------------------------------------------------------------------

as_list(v) := v if is_array(v)

as_list(v) := [v] if is_string(v)

as_list(v) := [v] if is_object(v)

as_list(v) := [] if {
	not is_array(v)
	not is_string(v)
	not is_object(v)
}

# A glob pattern from a policy ("iam:*", "*", "iam:Attach*") against a concrete lowercase action.
matches(pattern, action) if glob.match(pattern, [], action)

# Lowercase action patterns allowed by Terraform data-source statements.
allowed_from_data(statements) := {lower(a) |
	some s in as_list(statements)
	object.get(s, "effect", "Allow") != "Deny"
	some a in as_list(object.get(s, "actions", []))
}

# Lowercase action patterns allowed by an IAM policy JSON document.
allowed_from_json(statements) := {lower(a) |
	some s in as_list(statements)
	object.get(s, "Effect", "Allow") != "Deny"
	some a in as_list(object.get(s, "Action", []))
}

# ---- every policy document found in the plan -----------------------------------------------

# Data sources whose statements are already known at plan time.
policy_docs contains doc if {
	some r in input.prior_state.values.root_module.resources
	r.mode == "data"
	r.type == "aws_iam_policy_document"
	parsed := json.unmarshal(r.values.json)
	doc := {"address": r.address, "actions": allowed_from_json(parsed.Statement)}
}

# Data sources deferred to apply time because they refer to values not yet known.
policy_docs contains doc if {
	some rc in input.resource_changes
	rc.mode == "data"
	rc.type == "aws_iam_policy_document"
	doc := {"address": rc.address, "actions": allowed_from_data(rc.change.after.statement)}
}

# Inline JSON policies whose text is known at plan time.
policy_docs contains doc if {
	some rc in input.resource_changes
	rc.type in {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"}
	is_string(rc.change.after.policy)
	parsed := json.unmarshal(rc.change.after.policy)
	doc := {"address": rc.address, "actions": allowed_from_json(parsed.Statement)}
}

# ---- rules ---------------------------------------------------------------------------------

# 1. Privilege-escalation actions (S1, S3, S4 and similar).
deny contains msg if {
	some doc in policy_docs
	some pattern in doc.actions
	some action, reason in escalation_actions
	matches(pattern, action)
	msg := sprintf("%s: allows %s, which %s", [doc.address, action, reason])
}

# 2. iam:PassRole together with lambda:CreateFunction in one document (S2).
deny contains msg if {
	some doc in policy_docs
	some p1 in doc.actions
	matches(p1, "iam:passrole")
	some p2 in doc.actions
	matches(p2, "lambda:createfunction")
	msg := sprintf("%s: allows iam:PassRole with lambda:CreateFunction, so the caller can run code as any role it may pass (S2 pattern)", [doc.address])
}

# 3. A policy that allows every action.
deny contains msg if {
	some doc in policy_docs
	"*" in doc.actions
	msg := sprintf("%s: allows every action (\"*\")", [doc.address])
}

# 4. AdministratorAccess attached to a role or a user.
deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_iam_role_policy_attachment"
	is_string(rc.change.after.policy_arn)
	endswith(rc.change.after.policy_arn, "/AdministratorAccess")
	msg := sprintf("%s: attaches AdministratorAccess to role %s", [rc.address, rc.change.after.role])
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_iam_user_policy_attachment"
	is_string(rc.change.after.policy_arn)
	endswith(rc.change.after.policy_arn, "/AdministratorAccess")
	msg := sprintf("%s: attaches AdministratorAccess to user %s", [rc.address, rc.change.after.user])
}

# 5. Fail closed: an IAM policy whose text is unknown at plan time and is not built from an
# aws_iam_policy_document cannot be checked, so it is rejected instead of silently passing.
inline_policy_types := {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"}

# True when the resource's `policy` argument refers to an aws_iam_policy_document data source.
# The statements of that data source are checked separately by `policy_docs`.
policy_from_document(address) if {
	some r in input.configuration.root_module.resources
	r.address == address
	some ref in r.expressions.policy.references
	startswith(ref, "data.aws_iam_policy_document.")
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type in inline_policy_types
	rc.change.after != null
	# object.get, not a bare reference: an unknown value is simply absent from `after`, and
	# `not is_string(after.policy)` on an absent key is undefined rather than true.
	not is_string(object.get(rc.change.after, "policy", null))
	not policy_from_document(rc.address)
	msg := sprintf("%s: its policy text is unknown at plan time and is not built from aws_iam_policy_document, so the guardrails cannot check it", [rc.address])
}
