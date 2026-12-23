"""Tests for the Sigma rules and the matcher. Needs pyyaml; needs no AWS account or credentials.

Run from the repo root:  python3 -m unittest discover -s detections/tests -v

Real CloudTrail events are checked separately by detections/validate.sh. These tests use synthetic
events shaped like CloudTrail records, plus the committed clean-traffic fixture, so they run in CI.
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

DETECTIONS = Path(__file__).resolve().parent.parent
SIGMA = DETECTIONS / "sigma"
MATCHER = DETECTIONS / "sigma_match.py"
CLEAN = DETECTIONS / "fixtures" / "clean_traffic.json"

ACCOUNT = "000000000000"


def event(name, source, caller_type, caller_arn, params=None, event_id="e1"):
    """A lookup-events item: outer fields plus the CloudTrailEvent JSON string."""
    ct = {
        "eventVersion": "1.08",
        "userIdentity": {"type": caller_type, "arn": caller_arn, "accountId": ACCOUNT},
        "eventTime": "2026-12-23T05:00:00Z",
        "eventSource": source,
        "eventName": name,
        "awsRegion": "us-east-1",
        "requestParameters": params or {},
    }
    return {
        "EventId": event_id,
        "EventName": name,
        "EventSource": source,
        "CloudTrailEvent": json.dumps(ct),
    }


def assumed(role):
    return "AssumedRole", f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/session"


def user(name):
    return "IAMUser", f"arn:aws:iam::{ACCOUNT}:user/{name}"


# One attack event per rule file, shaped like what the real attack produced.
ATTACKS = {
    "s1_create_policy_version.yml": event(
        "CreatePolicyVersion", "iam.amazonaws.com", *assumed("lab-s1-start"),
        {"policyArn": f"arn:aws:iam::{ACCOUNT}:policy/lab-s1-dev-policy", "setAsDefault": "true"},
    ),
    "s3_update_trust_policy.yml": event(
        "UpdateAssumeRolePolicy", "iam.amazonaws.com", *assumed("lab-s3-start"),
        {"roleName": "lab-s3-admin"},
    ),
    "s4_attach_admin_policy.yml": event(
        "AttachRolePolicy", "iam.amazonaws.com", *assumed("lab-s4-start"),
        {"roleName": "lab-s4-start", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
    ),
    "s5_role_chain.yml": event(
        "AssumeRole", "sts.amazonaws.com", *assumed("lab-s5-start"),
        {"roleArn": f"arn:aws:iam::{ACCOUNT}:role/lab-s5-mid"},
    ),
    "s6_create_access_key.yml": event(
        "CreateAccessKey", "iam.amazonaws.com", *assumed("lab-s6-start"),
        {"userName": "lab-s6-admin"},
    ),
}


def run_matcher(rule, events, *extra):
    """Run sigma_match.py on a rule and a list of events. Returns (exit_code, stdout)."""
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump({"Events": events}, f)
        path = f.name
    try:
        p = subprocess.run(
            [sys.executable, str(MATCHER), str(rule), path, "--quiet", *extra],
            capture_output=True, text=True,
        )
    finally:
        Path(path).unlink()
    return p.returncode, p.stdout


class RuleFiles(unittest.TestCase):
    def test_every_rule_parses_and_has_required_fields(self):
        rules = sorted(SIGMA.glob("*.yml"))
        self.assertEqual(len(rules), len(ATTACKS), "a rule has no attack test, or the reverse")
        ids = set()
        for r in rules:
            doc = yaml.safe_load(r.read_text())
            for field in ("title", "id", "logsource", "detection", "level"):
                self.assertIn(field, doc, f"{r.name} is missing {field}")
            self.assertIn("condition", doc["detection"], r.name)
            self.assertNotIn(doc["id"], ids, f"duplicate rule id in {r.name}")
            ids.add(doc["id"])


class Detection(unittest.TestCase):
    def test_each_rule_fires_on_its_attack_event(self):
        for rule_file, ev in ATTACKS.items():
            with self.subTest(rule=rule_file):
                code, out = run_matcher(SIGMA / rule_file, [ev])
                self.assertEqual(code, 0, out)

    def test_no_rule_fires_on_clean_traffic(self):
        clean = json.loads(CLEAN.read_text())["Events"]
        for rule_file in ATTACKS:
            with self.subTest(rule=rule_file):
                code, out = run_matcher(SIGMA / rule_file, clean)
                self.assertEqual(code, 1, out)

    def test_s1_ignores_create_policy_version_that_is_not_made_default(self):
        ev = event(
            "CreatePolicyVersion", "iam.amazonaws.com", *assumed("lab-s1-start"),
            {"policyArn": "x", "setAsDefault": "false"},
        )
        code, _ = run_matcher(SIGMA / "s1_create_policy_version.yml", [ev])
        self.assertEqual(code, 1)

    def test_s4_ignores_attaching_a_non_admin_policy(self):
        ev = event(
            "AttachRolePolicy", "iam.amazonaws.com", *assumed("lab-s4-start"),
            {"roleName": "r", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
        )
        code, _ = run_matcher(SIGMA / "s4_attach_admin_policy.yml", [ev])
        self.assertEqual(code, 1)

    def test_s5_needs_the_caller_to_be_a_role_not_a_user(self):
        # First hop of the chain: the IAM user assumes the start role. Must not fire; the rule
        # detects the chain from its second hop.
        ev = event(
            "AssumeRole", "sts.amazonaws.com", *user("lab-operator"),
            {"roleArn": f"arn:aws:iam::{ACCOUNT}:role/lab-s5-start"},
        )
        code, _ = run_matcher(SIGMA / "s5_role_chain.yml", [ev])
        self.assertEqual(code, 1)


class ExpectCaller(unittest.TestCase):
    """--expect-caller exists because real accounts have unrelated matching events."""

    RULE = SIGMA / "s4_attach_admin_policy.yml"

    def noise(self):
        # Terraform attaching AdministratorAccess to a target role, as seen in the real account.
        return event(
            "AttachRolePolicy", "iam.amazonaws.com", *user("lab-operator"),
            {"roleName": "lab-s3-admin", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
            event_id="noise",
        )

    def test_noise_alone_does_not_count_as_detecting_the_attack(self):
        code, _ = run_matcher(self.RULE, [self.noise()], "--expect-caller", "lab-s4-start")
        self.assertEqual(code, 1)

    def test_attack_among_noise_is_detected(self):
        events = [self.noise(), ATTACKS["s4_attach_admin_policy.yml"]]
        code, out = run_matcher(self.RULE, events, "--expect-caller", "lab-s4-start")
        self.assertEqual(code, 0, out)
        self.assertIn("+1 unrelated", out)

    def test_without_expect_caller_noise_alone_matches(self):
        # This is the weakness --expect-caller fixes; the test documents it.
        code, _ = run_matcher(self.RULE, [self.noise()])
        self.assertEqual(code, 0)


class Allowlist(unittest.TestCase):
    """The allowlist removes legitimate admin noise, and creates a blind spot that must stay visible."""

    RULE = SIGMA / "s4_attach_admin_policy.yml"

    def allow(self, *patterns):
        f = tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False)
        yaml.safe_dump({"allow_callers": list(patterns)}, f)
        f.close()
        self.addCleanup(Path(f.name).unlink)
        return f.name

    def admin_event(self, principal_type, arn, eid="e"):
        return event(
            "AttachRolePolicy", "iam.amazonaws.com", principal_type, arn,
            {"roleName": "r", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, event_id=eid,
        )

    def test_suppresses_noise_and_still_detects_the_attack(self):
        noise = self.admin_event(*user("lab-operator"), eid="tf")
        events = [noise, ATTACKS["s4_attach_admin_policy.yml"]]
        code, out = run_matcher(
            self.RULE, events, "--expect-caller", "lab-s4-start",
            "--allowlist", self.allow("user/lab-operator"), "--max-other", "0",
        )
        self.assertEqual(code, 0, out)
        self.assertIn("+0 unrelated", out)
        self.assertIn("1 suppressed by allowlist", out)

    def test_pattern_must_match_the_whole_principal_not_a_prefix(self):
        evil = self.admin_event(*user("lab-operator-evil"))
        code, _ = run_matcher(self.RULE, [evil], "--allowlist", self.allow("user/lab-operator"))
        self.assertEqual(code, 0)  # not suppressed: a similar-looking name is not the allowlisted one

    def test_glob_matches_a_whole_role_family(self):
        ev = self.admin_event("AssumedRole", f"arn:aws:sts::{ACCOUNT}:assumed-role/ManagedAccountAdmin/Account")
        code, out = run_matcher(self.RULE, [ev], "--allowlist", self.allow("assumed-role/ManagedAccountAdmin/*"))
        self.assertEqual(code, 1)
        self.assertIn("all 1 from allowlisted principals", out)

    def test_blind_spot_attack_by_an_allowlisted_principal_is_not_alerted_but_is_reported_as_such(self):
        # A stolen lab-operator credential doing the attack: the allowlist silences the rule. The
        # matcher must say the matches were allowlisted, so silence is not mistaken for "nothing happened".
        stolen = self.admin_event(*user("lab-operator"))
        code, out = run_matcher(self.RULE, [stolen], "--allowlist", self.allow("user/lab-operator"))
        self.assertEqual(code, 1)
        self.assertIn("allowlisted principals", out)

    def test_max_other_exits_3_when_noise_remains(self):
        events = [self.admin_event(*user("someone-else"), eid="n"), ATTACKS["s4_attach_admin_policy.yml"]]
        code, out = run_matcher(
            self.RULE, events, "--expect-caller", "lab-s4-start",
            "--allowlist", self.allow("user/lab-operator"), "--max-other", "0",
        )
        self.assertEqual(code, 3, out)
        self.assertIn("too noisy", out)

    def test_bad_allowlist_is_a_usage_error_not_silently_ignored(self):
        f = tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False)
        f.write("allow_callers: not-a-list\n")
        f.close()
        self.addCleanup(Path(f.name).unlink)
        code, _ = run_matcher(self.RULE, [ATTACKS["s4_attach_admin_policy.yml"]], "--allowlist", f.name)
        self.assertEqual(code, 2)

    def test_committed_allowlist_is_valid_and_holds_no_account_id(self):
        text = (DETECTIONS / "allowlist.yml").read_text()
        doc = yaml.safe_load(text)
        self.assertTrue(doc["allow_callers"])
        self.assertNotRegex(text, r"\b\d{12}\b")

    def test_the_committed_allowlist_does_not_hide_the_lab_attack_roles(self):
        # The attack identities must never be allowlisted, or the rules could not detect the attacks.
        patterns = yaml.safe_load((DETECTIONS / "allowlist.yml").read_text())["allow_callers"]
        import fnmatch
        for role in ("lab-s1-start", "lab-s3-start", "lab-s4-start", "lab-s5-start", "lab-s5-mid", "lab-s6-start"):
            self.assertFalse(any(fnmatch.fnmatchcase(f"assumed-role/{role}/session", p) for p in patterns), role)


class Conditions(unittest.TestCase):
    """The condition parser, on a throwaway rule."""

    def run_rule(self, detection, ev):
        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as f:
            yaml.safe_dump({"title": "t", "detection": detection}, f)
            path = f.name
        try:
            return run_matcher(path, [ev])[0]
        finally:
            Path(path).unlink()

    def ev(self):
        return event("CreateAccessKey", "iam.amazonaws.com", *assumed("r"))

    def test_and_not(self):
        det = {
            "a": {"eventName": "CreateAccessKey"},
            "b": {"userIdentity.type": "IAMUser"},
            "condition": "a and not b",
        }
        self.assertEqual(self.run_rule(det, self.ev()), 0)

    def test_or(self):
        det = {
            "a": {"eventName": "Nope"},
            "b": {"eventName": "CreateAccessKey"},
            "condition": "a or b",
        }
        self.assertEqual(self.run_rule(det, self.ev()), 0)

    def test_list_value_is_or_within_the_field(self):
        det = {"a": {"eventName": ["Nope", "CreateAccessKey"]}, "condition": "a"}
        self.assertEqual(self.run_rule(det, self.ev()), 0)

    def test_all_of_prefix(self):
        det = {
            "sel1": {"eventName": "CreateAccessKey"},
            "sel2": {"eventName": "Nope"},
            "condition": "all of sel*",
        }
        self.assertEqual(self.run_rule(det, self.ev()), 1)

    def test_contains_is_case_insensitive(self):
        det = {"a": {"eventSource|contains": "IAM"}, "condition": "a"}
        self.assertEqual(self.run_rule(det, self.ev()), 0)


if __name__ == "__main__":
    unittest.main()
