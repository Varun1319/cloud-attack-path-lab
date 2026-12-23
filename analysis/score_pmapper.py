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


NODES = re.compile(r"#\s*of\s*Nodes:\s*(\d+)", re.IGNORECASE)


def parse_nodes(text: str):
    """The principal count from `pmapper graph display`, or None if the line is not found."""
    m = NODES.search(text)
    return int(m.group(1)) if m else None


def graph_control(display_text: str, expected_nodes):
    """Is the graph fresh? PMapper only REPORTS escalating principals, so "no hardened role is
    listed" is meaningless if the graph was built before the hardened roles existed. The graph's node
    count (users + roles) must equal the account's current count.

    Returns (status, detail) where status is "pass", "fail" or "unverified"."""
    if expected_nodes is None:
        return "unverified", "no expected node count was supplied"
    nodes = parse_nodes(display_text)
    if nodes is None:
        return "unverified", "could not find '# of Nodes' in the graph display output"
    if nodes == expected_nodes:
        return "pass", f"graph has {nodes} principals, the same as the account"
    return "fail", f"graph has {nodes} principals but the account has {expected_nodes}: stale or partial graph"


def score(escalating: set, truth: dict, hardened_prefix: str = "") -> dict:
    rows = []
    expected = set()
    for s in truth["scenarios"]:
        expected.add(s["start_role"])
        expected.update(s.get("also_escalating", []))
        rows.append({**s, "found": s["start_role"] in escalating})
    hardened = sorted(n for n in escalating if hardened_prefix and n.startswith(hardened_prefix))
    unexpected = sorted(n for n in escalating - expected if n not in hardened)

    vulnerable = [r for r in rows if r["iam_vulnerable"]]
    testable = [r for r in vulnerable if r["exploitable_here"] != "no"]
    return {
        "rows": rows,
        "hardened": hardened,
        "unexpected": unexpected,
        "found_all": sum(r["found"] for r in vulnerable),
        "total_all": len(vulnerable),
        "found_testable": sum(r["found"] for r in testable),
        "total_testable": len(testable),
    }


def render_hardened(result: dict, prefix: str, control) -> str:
    status, detail = control
    out = ["", f"## Hardened stack (principals named `{prefix}*`)", ""]
    out.append(f"- Control, is the graph fresh: **{status}**. {detail}.")
    if status == "pass":
        if result["hardened"]:
            out.append("- **Escalating hardened principals: " + ", ".join(result["hardened"]) + ".** "
                       "The hardening did not remove every path.")
        else:
            out.append("- No hardened principal can escalate. Because the control passed, this means the "
                       "hardened roles were in the graph and PMapper found nothing, not that they were missing.")
    else:
        out.append("- Without a passing control, an empty result cannot be trusted, so no hardened claim is made.")
        if result["hardened"]:
            out.append("- Escalating hardened principals: " + ", ".join(result["hardened"]) + ".")
    return "\n".join(out)


def render(result: dict, tool: str, note: str, hardened_section: str = "") -> str:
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
    if hardened_section:
        out.append(hardened_section)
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
    ap.add_argument("--hardened-prefix", default="", help="e.g. lab-hard-: also check that no such principal escalates")
    ap.add_argument("--graph-display", help="saved output of: pmapper graph display (for the freshness control)")
    ap.add_argument("--expect-nodes", type=int, help="the account's current number of IAM users + roles")
    args = ap.parse_args()

    text = pathlib.Path(args.raw).read_text()
    truth = json.loads(pathlib.Path(args.truth).read_text())
    escalating = parse_escalating(text)
    if not escalating:
        print("no 'can escalate privileges' lines found; is this the right file?", file=sys.stderr)
        return 1

    result = score(escalating, truth, args.hardened_prefix)
    section = ""
    rc = 0
    if args.hardened_prefix:
        display = pathlib.Path(args.graph_display).read_text() if args.graph_display else ""
        control = graph_control(display, args.expect_nodes)
        section = render_hardened(result, args.hardened_prefix, control)
        # Non-zero when a hardened principal escalates, or when the control could not confirm a fresh graph.
        if result["hardened"] or control[0] != "pass":
            rc = 1

    md = render(result, args.tool, args.note, section)
    if args.out:
        pathlib.Path(args.out).write_text(md)
        print(f"wrote {args.out}")
    else:
        print(md)
    return rc


if __name__ == "__main__":
    sys.exit(main())
