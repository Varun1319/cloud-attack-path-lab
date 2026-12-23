#!/usr/bin/env python3
"""Score PMapper's privilege-escalation output against scenarios/ground_truth.json.

Usage:
    pmapper query -s 'preset privesc *' > results/raw/pmapper_privesc.txt
    python3 analysis/score_pmapper.py results/raw/pmapper_privesc.txt --out results/pmapper_score.md

Scoring rules:
  - A scenario is FOUND when its start role appears as a principal that "can escalate privileges".
  - A principal listed in a scenario's `also_escalating` is expected, so it is not an extra finding.
  - Any other escalating principal is reported as UNEXPECTED and needs a manual decision: either a
    false positive, or a real path missing from the ground truth (then add it there).
  - The headline counts are given twice: over every scenario whose IAM configuration is vulnerable,
    and over only those that are not known to be unexploitable in the lab account.

The raw input holds your account ID, so it lives in results/raw/ (gitignored). The table this script
writes names only roles, so it is safe to commit.
"""
import argparse
import json
import pathlib
import re
import sys

ESCALATE = re.compile(
    r"^(?P<kind>role|user)/(?P<name>\S+) can escalate privileges by accessing "
    r"the administrative principal (?P<target>\S+):\s*$"
)


def parse_escalating(text: str) -> set:
    """Names of principals PMapper says can escalate (without the role/ or user/ prefix)."""
    found = set()
    for line in text.splitlines():
        m = ESCALATE.match(line.strip())
        if m:
            found.add(m.group("name"))
    return found


def score(escalating: set, truth: dict) -> dict:
    rows = []
    expected = set()
    for s in truth["scenarios"]:
        expected.add(s["start_role"])
        expected.update(s.get("also_escalating", []))
        rows.append({**s, "found": s["start_role"] in escalating})
    unexpected = sorted(escalating - expected)

    vulnerable = [r for r in rows if r["iam_vulnerable"]]
    testable = [r for r in vulnerable if r["exploitable_here"] != "no"]
    return {
        "rows": rows,
        "unexpected": unexpected,
        "found_all": sum(r["found"] for r in vulnerable),
        "total_all": len(vulnerable),
        "found_testable": sum(r["found"] for r in testable),
        "total_testable": len(testable),
    }


def render(result: dict, tool: str, note: str) -> str:
    out = [
        "# PMapper score",
        "",
        f"Tool: {tool}",
        "",
        "| ID | Technique | PMapper reports it | Exploitable in lab account |",
        "|---|---|---|---|",
    ]
    for r in result["rows"]:
        out.append(
            f"| {r['id']} | {r['technique']} | {'found' if r['found'] else '**missed**'} "
            f"| {r['exploitable_here']} |"
        )
    out += [
        "",
        f"- Found {result['found_all']} of {result['total_all']} scenarios whose IAM configuration is vulnerable.",
        f"- Found {result['found_testable']} of {result['total_testable']} when scenarios known to be "
        "unexploitable in this account are left out.",
    ]
    if result["unexpected"]:
        out.append(
            "- Unexpected escalating principals (decide: false positive, or a path missing from the "
            "ground truth): " + ", ".join(result["unexpected"])
        )
    else:
        out.append("- No unexpected escalating principals.")
    if note:
        out += ["", note]
    out.append("")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("raw", help="saved output of: pmapper query -s 'preset privesc *'")
    ap.add_argument("--truth", default="scenarios/ground_truth.json")
    ap.add_argument("--out", help="write the markdown table here instead of printing it")
    ap.add_argument("--tool", default="PMapper 1.1.5")
    ap.add_argument("--note", default="")
    args = ap.parse_args()

    text = pathlib.Path(args.raw).read_text()
    truth = json.loads(pathlib.Path(args.truth).read_text())
    escalating = parse_escalating(text)
    if not escalating:
        print("no 'can escalate privileges' lines found; is this the right file?", file=sys.stderr)
        return 1

    md = render(score(escalating, truth), args.tool, args.note)
    if args.out:
        pathlib.Path(args.out).write_text(md)
        print(f"wrote {args.out}")
    else:
        print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
