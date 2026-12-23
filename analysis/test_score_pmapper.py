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


if __name__ == "__main__":
    unittest.main()
