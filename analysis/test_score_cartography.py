"""Tests for score_cartography.py. Run from the repo root:  python3 -m unittest discover -s analysis"""
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import score_cartography as sc  # noqa: E402

TRUTH = json.loads((pathlib.Path(__file__).parent.parent / "scenarios" / "ground_truth.json").read_text())


def finding(name, actions):
    return {"principal_name": name, "principal_identifier": f"arn:aws:iam::1:role/{name}", "actions": actions}


def output(rule_id, *findings):
    """Shaped like `cartography-rules run --output json`: a list of rule results holding facts."""
    return [{"rule_id": rule_id, "facts": [{"fact_id": "f", "findings": list(findings)}]}]


# What the rules should report for the baseline, per my reading of their Cypher.
IDENTITY = output(
    "identity_administration_privileges",
    finding("lab-s1-start", ["iam:CreatePolicyVersion"]),
    finding("lab-s3-start", ["iam:UpdateAssumeRolePolicy"]),
    finding("lab-s4-start", ["iam:AttachRolePolicy"]),
    finding("lab-s6-start", ["iam:CreateAccessKey"]),
    finding("lab-s3-admin", ["*"]),
)


class Collect(unittest.TestCase):
    def test_finds_findings_wherever_they_are_nested(self):
        got = sc.collect(IDENTITY)
        self.assertEqual({n for _, n, _ in got}, {"lab-s1-start", "lab-s3-start", "lab-s4-start", "lab-s6-start", "lab-s3-admin"})
        self.assertEqual({r for r, _, _ in got}, {"identity_administration_privileges"})

    def test_ignores_dicts_that_are_not_findings(self):
        self.assertEqual(sc.collect({"rule_id": "r", "facts": [{"name": "x"}]}), [])

    def test_load_json_skips_leading_log_lines(self):
        self.assertEqual(sc.load_json('INFO connecting\n[{"a": 1}]\n'), [{"a": 1}])
        with self.assertRaises(ValueError):
            sc.load_json("no json at all")


class Score(unittest.TestCase):
    def score(self, *outputs, prefix=""):
        f = []
        for o in outputs:
            f += sc.collect(o)
        return sc.score(f, TRUTH, prefix)

    def test_expected_baseline_result(self):
        r = self.score(IDENTITY)
        found = {x["id"]: x["found"] for x in r["rows"]}
        self.assertEqual(found, {"S1": True, "S2": False, "S3": True, "S4": True, "S5": False, "S6": True})
        self.assertEqual((r["found_all"], r["total_all"]), (4, 6))
        self.assertEqual((r["found_testable"], r["total_testable"]), (4, 5))  # S2 is unexploitable here
        self.assertEqual(r["other"], ["lab-s3-admin"])

    def test_flagged_for_the_wrong_action_is_not_found(self):
        r = self.score(output("identity_administration_privileges", finding("lab-s1-start", ["iam:CreateUser"])))
        s1 = next(x for x in r["rows"] if x["id"] == "S1")
        self.assertTrue(s1["flagged"])
        self.assertFalse(s1["found"])  # flagged, but not for iam:CreatePolicyVersion
        self.assertIn("not for the key action", sc.render(r, "", None, "t", ""))

    def test_action_match_is_case_insensitive(self):
        r = self.score(output("r", finding("lab-s1-start", ["IAM:createpolicyversion"])))
        self.assertTrue(next(x for x in r["rows"] if x["id"] == "S1")["found"])

    def test_two_rules_are_merged_per_principal(self):
        r = self.score(
            output("a", finding("lab-s4-start", ["iam:PutRolePolicy"])),
            output("b", finding("lab-s4-start", ["iam:AttachRolePolicy"])),
        )
        s4 = next(x for x in r["rows"] if x["id"] == "S4")
        self.assertTrue(s4["found"])
        self.assertEqual(s4["rules"], ["a", "b"])

    def test_predictions_are_compared_and_mismatches_named(self):
        # S5 predicted missed; if the tool flagged it for sts:AssumeRole the prediction was wrong.
        r = self.score(IDENTITY, output("x", finding("lab-s5-start", ["sts:AssumeRole"])))
        out = sc.render(r, "", None, "t", "")
        self.assertIn("did NOT match for S5", out)
        self.assertIn("all matched", sc.render(self.score(IDENTITY), "", None, "t", ""))


class Hardened(unittest.TestCase):
    GOOD = {"hardened_principals": 11, "baseline_principals": 14, "hardened_start_roles_with_statements": 6}

    def test_control_pass_fail_and_unverified(self):
        self.assertEqual(sc.control_status(self.GOOD)[0], "pass")
        self.assertEqual(sc.control_status({**self.GOOD, "hardened_principals": 0})[0], "fail")
        self.assertEqual(sc.control_status({**self.GOOD, "hardened_start_roles_with_statements": 0})[0], "fail")
        self.assertEqual(sc.control_status(None)[0], "unverified")
        self.assertEqual(sc.control_status({"x": 1})[0], "unverified")

    def test_empty_hardened_result_is_claimed_clean_only_with_a_passing_control(self):
        r = sc.score(sc.collect(IDENTITY), TRUTH, "lab-hard-")
        self.assertIn("No hardened principal is flagged", sc.render(r, "lab-hard-", self.GOOD, "t", ""))
        stale = sc.render(r, "lab-hard-", {**self.GOOD, "hardened_principals": 0}, "t", "")
        self.assertIn("no hardened claim is made", stale)
        self.assertNotIn("No hardened principal is flagged", stale)

    def test_flagged_hardened_principal_is_reported(self):
        f = sc.collect(IDENTITY) + sc.collect(output("r", finding("lab-hard-s1-start", ["iam:CreatePolicyVersion"])))
        r = sc.score(f, TRUTH, "lab-hard-")
        self.assertEqual(r["hardened"], ["lab-hard-s1-start"])
        self.assertIn("Flagged hardened principals: lab-hard-s1-start", sc.render(r, "lab-hard-", self.GOOD, "t", ""))
        self.assertEqual(r["other"], ["lab-s3-admin"])  # hardened principals are not double-listed


if __name__ == "__main__":
    unittest.main()
