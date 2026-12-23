"""Tests for score_pmapper.py. Run from the repo root:  python3 -m unittest discover -s analysis"""
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import score_pmapper as sp  # noqa: E402

TRUTH = {
    "scenarios": [
        {"id": "A", "start_role": "lab-a-start", "technique": "t", "also_escalating": [],
         "iam_vulnerable": True, "exploitable_here": "untested"},
        {"id": "B", "start_role": "lab-b-start", "technique": "t", "also_escalating": ["lab-b-mid"],
         "iam_vulnerable": True, "exploitable_here": "untested"},
        {"id": "C", "start_role": "lab-c-start", "technique": "t", "also_escalating": [],
         "iam_vulnerable": True, "exploitable_here": "no"},
    ]
}

SAMPLE = """\
role/lab-a-start can escalate privileges by accessing the administrative principal role/x:
   role/lab-a-start can access via sts:AssumeRole role/x

role/lab-b-mid can escalate privileges by accessing the administrative principal role/x:
   role/lab-b-mid can access via sts:AssumeRole role/x

user/stray can escalate privileges by accessing the administrative principal role/x:
   user/stray can do something
"""


class ScoreTests(unittest.TestCase):
    def test_parse_names_without_prefix(self):
        self.assertEqual(sp.parse_escalating(SAMPLE), {"lab-a-start", "lab-b-mid", "stray"})

    def test_parse_ignores_detail_lines_and_noise(self):
        self.assertEqual(sp.parse_escalating("   role/q can update the trust document to access role/z\nhello"), set())

    def test_found_missed_and_extras(self):
        r = sp.score(sp.parse_escalating(SAMPLE), TRUTH)
        by_id = {x["id"]: x["found"] for x in r["rows"]}
        self.assertEqual(by_id, {"A": True, "B": False, "C": False})  # B's start role was not reported
        self.assertEqual(r["unexpected"], ["stray"])  # lab-b-mid is expected, stray is not

    def test_headline_counts_split_untestable(self):
        r = sp.score({"lab-a-start"}, TRUTH)
        self.assertEqual((r["found_all"], r["total_all"]), (1, 3))
        self.assertEqual((r["found_testable"], r["total_testable"]), (1, 2))  # C is unexploitable

    def test_real_ground_truth_file_is_consistent(self):
        path = pathlib.Path(__file__).parent.parent / "scenarios" / "ground_truth.json"
        truth = json.loads(path.read_text())
        ids = [s["id"] for s in truth["scenarios"]]
        self.assertEqual(len(ids), len(set(ids)))
        for s in truth["scenarios"]:
            self.assertIn(s["exploitable_here"], {"yes", "no", "untested"})
            self.assertRegex(s["key_action"], r"^[a-z0-9]+:[A-Za-z*]+$")


class HardenedTests(unittest.TestCase):
    def test_hardened_principals_are_split_out_of_unexpected(self):
        r = sp.score({"lab-a-start", "lab-hard-x", "stray"}, TRUTH, "lab-hard-")
        self.assertEqual(r["hardened"], ["lab-hard-x"])
        self.assertEqual(r["unexpected"], ["stray"])

    def test_no_prefix_means_no_hardened_section(self):
        self.assertEqual(sp.score({"lab-hard-x"}, TRUTH)["hardened"], [])

    def test_parse_nodes(self):
        self.assertEqual(sp.parse_nodes("Graph Data for Account:  1\n  # of Nodes:              57 (4 admins)\n"), 57)
        self.assertIsNone(sp.parse_nodes("nothing here"))

    def test_control_passes_only_when_counts_match(self):
        text = "# of Nodes:   57 (4 admins)"
        self.assertEqual(sp.graph_control(text, 57)[0], "pass")
        self.assertEqual(sp.graph_control(text, 46)[0], "fail")  # graph built before 11 new principals

    def test_control_is_unverified_not_pass_when_it_cannot_check(self):
        self.assertEqual(sp.graph_control("garbage", 57)[0], "unverified")
        self.assertEqual(sp.graph_control("# of Nodes: 57", None)[0], "unverified")

    def test_clean_result_is_not_claimed_without_a_passing_control(self):
        r = sp.score({"lab-a-start"}, TRUTH, "lab-hard-")
        stale = sp.render_hardened(r, "lab-hard-", sp.graph_control("# of Nodes: 46", 57))
        self.assertIn("no hardened claim is made", stale)
        self.assertNotIn("No hardened principal can escalate", stale)
        fresh = sp.render_hardened(r, "lab-hard-", sp.graph_control("# of Nodes: 57", 57))
        self.assertIn("No hardened principal can escalate", fresh)

    def test_escalating_hardened_principal_is_reported(self):
        r = sp.score({"lab-hard-x"}, TRUTH, "lab-hard-")
        out = sp.render_hardened(r, "lab-hard-", sp.graph_control("# of Nodes: 57", 57))
        self.assertIn("did not remove every path", out)


if __name__ == "__main__":
    unittest.main()
