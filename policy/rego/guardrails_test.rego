package lab.guardrails_test

import data.lab.guardrails
import rego.v1

# A plan with one deferred data-source policy document.
doc_plan(actions) := {"resource_changes": [{
	"address": "data.aws_iam_policy_document.x",
	"mode": "data",
	"type": "aws_iam_policy_document",
	"change": {"actions": ["read"], "after": {"statement": [{
		"effect": null,
		"actions": actions,
		"resources": [null],
	}]}},
}]}

# A plan with one inline JSON policy on a managed resource.
json_plan(policy) := {"resource_changes": [{
	"address": "aws_iam_policy.x",
	"mode": "managed",
	"type": "aws_iam_policy",
	"change": {"actions": ["create"], "after": {"policy": policy}},
}]}

# A plan whose document was already read at plan time.
prior_plan(json_text) := {"prior_state": {"values": {"root_module": {"resources": [{
	"address": "data.aws_iam_policy_document.y",
	"mode": "data",
	"type": "aws_iam_policy_document",
	"values": {"json": json_text},
}]}}}}

attach_plan(arn) := {"resource_changes": [{
	"address": "aws_iam_role_policy_attachment.x",
	"mode": "managed",
	"type": "aws_iam_role_policy_attachment",
	"change": {"actions": ["create"], "after": {"policy_arn": arn, "role": "lab-r"}},
}]}

has_msg(result, text) if {
	some m in result
	contains(m, text)
}

test_create_policy_version_denied if {
	r := guardrails.deny with input as doc_plan(["iam:CreatePolicyVersion"])
	count(r) == 1
	has_msg(r, "iam:createpolicyversion")
}

test_update_assume_role_policy_denied if {
	r := guardrails.deny with input as doc_plan(["iam:UpdateAssumeRolePolicy"])
	has_msg(r, "iam:updateassumerolepolicy")
}

test_attach_role_policy_denied if {
	r := guardrails.deny with input as doc_plan(["iam:AttachRolePolicy"])
	has_msg(r, "iam:attachrolepolicy")
}

test_iam_wildcard_covers_every_escalation_action if {
	r := guardrails.deny with input as doc_plan(["iam:*"])
	count(r) == count(guardrails.escalation_actions)
}

test_prefix_wildcard_matches if {
	r := guardrails.deny with input as doc_plan(["iam:Attach*"])
	has_msg(r, "iam:attachrolepolicy")
	has_msg(r, "iam:attachuserpolicy")
	not has_msg(r, "iam:createpolicyversion")
}

test_full_wildcard_denied if {
	r := guardrails.deny with input as doc_plan(["*"])
	has_msg(r, "allows every action")
}

test_passrole_with_lambda_denied if {
	r := guardrails.deny with input as doc_plan(["iam:PassRole", "lambda:CreateFunction"])
	has_msg(r, "S2 pattern")
}

test_passrole_alone_allowed if {
	r := guardrails.deny with input as doc_plan(["iam:PassRole"])
	count(r) == 0
}

test_read_only_allowed if {
	r := guardrails.deny with input as doc_plan(["iam:GetPolicy", "s3:GetObject", "lambda:InvokeFunction"])
	count(r) == 0
}

test_matching_is_case_insensitive if {
	r := guardrails.deny with input as doc_plan(["IAM:createpolicyVERSION"])
	count(r) == 1
}

test_deny_statement_is_not_a_grant if {
	plan := {"resource_changes": [{
		"address": "data.aws_iam_policy_document.x",
		"mode": "data",
		"type": "aws_iam_policy_document",
		"change": {"actions": ["read"], "after": {"statement": [{
			"effect": "Deny",
			"actions": ["iam:CreatePolicyVersion"],
		}]}},
	}]}
	r := guardrails.deny with input as plan
	count(r) == 0
}

test_inline_json_policy_checked if {
	policy := "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"iam:CreatePolicyVersion\",\"Resource\":\"*\"}]}"
	r := guardrails.deny with input as json_plan(policy)
	has_msg(r, "iam:createpolicyversion")
}

test_inline_json_single_statement_object if {
	policy := "{\"Statement\":{\"Effect\":\"Allow\",\"Action\":[\"iam:PutRolePolicy\"],\"Resource\":\"*\"}}"
	r := guardrails.deny with input as json_plan(policy)
	has_msg(r, "iam:putrolepolicy")
}

test_inline_json_deny_not_a_grant if {
	policy := "{\"Statement\":[{\"Effect\":\"Deny\",\"Action\":\"iam:*\",\"Resource\":\"*\"}]}"
	r := guardrails.deny with input as json_plan(policy)
	count(r) == 0
}

# Fail closed: this used to pass silently (the policy text is unknown, so nothing was checked).
test_unknown_inline_policy_fails_closed if {
	plan := {"resource_changes": [{
		"address": "aws_iam_role_policy.x",
		"mode": "managed",
		"type": "aws_iam_role_policy",
		"change": {"actions": ["create"], "after": {"role": "r"}},
	}]}
	r := guardrails.deny with input as plan
	count(r) == 1
	has_msg(r, "cannot check it")
}

# An unknown policy built from an aws_iam_policy_document is fine: the document is checked itself.
test_unknown_policy_from_document_is_not_rejected_as_unreadable if {
	plan := {
		"resource_changes": [{
			"address": "aws_iam_policy.x",
			"mode": "managed",
			"type": "aws_iam_policy",
			"change": {"actions": ["create"], "after": {"name": "n"}},
		}],
		"configuration": {"root_module": {"resources": [{
			"address": "aws_iam_policy.x",
			"expressions": {"policy": {"references": [
				"data.aws_iam_policy_document.d.json",
				"data.aws_iam_policy_document.d",
			]}},
		}]}},
	}
	r := guardrails.deny with input as plan
	count(r) == 0
}

# A policy that mentions a resource ARN is unknown too, and a reference to a role is not a document.
test_unknown_policy_built_from_resource_reference_is_rejected if {
	plan := {
		"resource_changes": [{
			"address": "aws_iam_role_policy.x",
			"mode": "managed",
			"type": "aws_iam_role_policy",
			"change": {"actions": ["create"], "after": {"name": "n"}},
		}],
		"configuration": {"root_module": {"resources": [{
			"address": "aws_iam_role_policy.x",
			"expressions": {"policy": {"references": ["aws_iam_role.r.arn", "aws_iam_role.r"]}},
		}]}},
	}
	r := guardrails.deny with input as plan
	has_msg(r, "cannot check it")
}

# Deleting a policy has no `after`, and must not be reported as unreadable.
test_deleted_policy_not_flagged_as_unreadable if {
	plan := {"resource_changes": [{
		"address": "aws_iam_role_policy.x",
		"mode": "managed",
		"type": "aws_iam_role_policy",
		"change": {"actions": ["delete"], "after": null},
	}]}
	r := guardrails.deny with input as plan
	count(r) == 0
}

test_prior_state_document_checked if {
	text := "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"iam:CreatePolicyVersion\",\"Resource\":\"*\"}]}"
	r := guardrails.deny with input as prior_plan(text)
	has_msg(r, "iam:createpolicyversion")
}

test_admin_attachment_denied if {
	r := guardrails.deny with input as attach_plan("arn:aws:iam::aws:policy/AdministratorAccess")
	has_msg(r, "attaches AdministratorAccess to role lab-r")
}

test_other_managed_policy_allowed if {
	r := guardrails.deny with input as attach_plan("arn:aws:iam::aws:policy/ReadOnlyAccess")
	count(r) == 0
}

test_create_access_key_denied if {
	r := guardrails.deny with input as doc_plan(["iam:CreateAccessKey"])
	count(r) == 1
	has_msg(r, "iam:createaccesskey")
}

test_admin_attachment_to_user_denied if {
	plan := {"resource_changes": [{
		"address": "aws_iam_user_policy_attachment.x",
		"mode": "managed",
		"type": "aws_iam_user_policy_attachment",
		"change": {"actions": ["create"], "after": {
			"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
			"user": "lab-u",
		}},
	}]}
	r := guardrails.deny with input as plan
	has_msg(r, "attaches AdministratorAccess to user lab-u")
}

test_empty_plan_allowed if {
	r := guardrails.deny with input as {}
	count(r) == 0
}
