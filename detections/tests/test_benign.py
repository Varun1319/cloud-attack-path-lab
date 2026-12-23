"""Tests for validate_benign.py, using synthetic events shaped like what attacks/benign_activity.sh produces.
Run from the repo root:  python3 -m unittest discover -s detections/tests -v"""
import json
import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))
import validate_benign as vb  # noqa: E402
from test_rules import ACCOUNT, assumed, event, user  # noqa: E402

SIGMA = HERE.parent / "sigma"
ALLOW = HERE.parent / "allowlist.yml"


def benign_run():
    """The events a clean run of attacks/benign_activity.sh leaves in CloudTrail."""
    op = user("lab-operator")
    pol = f"arn:aws:iam::{ACCOUNT}:policy/lab-benign-policy"
    return [
        event("CreatePolicyVersion", "iam.amazonaws.com", *op, {"policyArn": pol, "setAsDefault": False}, "a"),
        event("CreatePolicyVersion", "iam.amazonaws.com", *op, {"policyArn": pol, "setAsDefault": True}, "b"),
        event("UpdateAssumeRolePolicy", "iam.amazonaws.com", *op, {"roleName": "lab-benign-role"}, "c"),
        event("AttachRolePolicy", "iam.amazonaws.com", *op,
              {"roleName": "lab-benign-role", "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}, "d"),
        event("CreateAccessKey", "iam.amazonaws.com", *op, {"userName": "lab-benign-user"}, "e"),
        event("AssumeRole", "sts.amazonaws.com", *op, {"roleArn": f"arn:aws:iam::{ACCOUNT}:role/lab-benign-role"}, "f"),
        event("AssumeRole", "sts.amazonaws.com", *assumed("lab-benign-role"),
              {"roleArn": f"arn:aws:iam::{ACCOUNT}:role/lab-benign-role2"}, "g"),
    ]


def failed(ev):
    ct = json.loads(ev["CloudTrailEvent"])
    ct["errorCode"] = "AccessDenied"
    return {**ev, "CloudTrailEvent": json.dumps(ct)}


class Benign(unittest.TestCase):
    def rows(self, events):
        return {r["rule"]: r for r in vb.evaluate(vb.benign_only(events), SIGMA, ALLOW)}

    def test_a_clean_run_matches_every_expectation(self):
        rows = self.rows(benign_run())
        self.assertTrue(all(r["ok"] for r in rows.values()), rows)
        self.assertEqual((rows["s1_create_policy_version.yml"]["raw"], rows["s1_create_policy_version.yml"]["tuned"]), (1, 0))
        self.assertEqual((rows["s5_role_chain.yml"]["raw"], rows["s5_role_chain.yml"]["tuned"]), (1, 1))

    def test_missing_events_are_reported_not_passed(self):
        gaps = vb.missing_events(vb.benign_only([e for e in benign_run() if e["EventName"] != "CreateAccessKey"]))
        self.assertIn("CreateAccessKey", gaps)

    def test_an_empty_pull_is_missing_everything(self):
        self.assertEqual(set(vb.missing_events([])), set(vb.REQUIRED))

    def test_events_for_other_resources_are_ignored(self):
        other = event("CreateAccessKey", "iam.amazonaws.com", *user("lab-operator"), {"userName": "someone-real"}, "z")
        self.assertEqual(vb.benign_only([other]), [])

    def test_failed_retries_do_not_change_the_counts(self):
        # A failed assume-role attempt by role1 during IAM propagation must not add an S5 match.
        retry = failed(event("AssumeRole", "sts.amazonaws.com", *assumed("lab-benign-role"),
                             {"roleArn": f"arn:aws:iam::{ACCOUNT}:role/lab-benign-role2"}, "h"))
        rows = self.rows(benign_run() + [retry])
        self.assertEqual(rows["s5_role_chain.yml"]["raw"], 1)

    def test_a_rule_that_starts_firing_on_benign_activity_is_flagged(self):
        # If S6 ever fired on an IAM user making their own key, the check must say so.
        noisy = benign_run() + [event("CreateAccessKey", "iam.amazonaws.com", *assumed("lab-benign-role"),
                                      {"userName": "lab-benign-user"}, "n")]
        rows = self.rows(noisy)
        self.assertFalse(rows["s6_create_access_key.yml"]["ok"])

    def test_a_missing_allowlist_entry_is_visible(self):
        # Same events, but the operator is not allowlisted: S1 and S3 would then alert on routine admin work.
        import tempfile
        import yaml
        f = tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False)
        yaml.safe_dump({"allow_callers": ["user/somebody-else"]}, f)
        f.close()
        rows = {r["rule"]: r for r in vb.evaluate(vb.benign_only(benign_run()), SIGMA, pathlib.Path(f.name))}
        pathlib.Path(f.name).unlink()
        self.assertEqual(rows["s1_create_policy_version.yml"]["tuned"], 1)
        self.assertFalse(rows["s1_create_policy_version.yml"]["ok"])


if __name__ == "__main__":
    unittest.main()
