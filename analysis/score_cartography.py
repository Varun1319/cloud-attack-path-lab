#!/usr/bin/env python3
"""Score Cartography's built-in AWS IAM rules against scenarios/ground_truth.json.

Cartography is a graph database of cloud assets, not a path finder. It does ship two rules that
bear on privilege escalation, and this scores those exactly as shipped (no queries of my own, so
the result measures the tool and not my Cypher):

    identity_administration_privileges   principals holding iam:Create*, Attach*, Put*, Update*, Add*
    policy_administration_privileges     principals holding CreatePolicy(Version), Attach/Detach/Put*Policy

Usage:
    cartography-rules run identity_administration_privileges --output json > results/raw/cartography_identity.json
    cartography-rules run policy_administration_privileges   --output json > results/raw/cartography_policy.json
    python3 analysis/cartography_control.py > results/raw/cartography_control.json
    python3 analysis/score_cartography.py results/raw/cartography_identity.json \\
        results/raw/cartography_policy.json --control results/raw/cartography_control.json \\
        --hardened-prefix lab-hard- --out results/cartography_score.md

Scoring: a scenario is FOUND only when its start role is flagged FOR ITS KEY ACTION (ground_truth.json
`key_action`). Being flagged for some other action does not count, since that would credit a tool
for a finding that has nothing to do with the path.

PREDICTED below was written from reading the two rules' Cypher, before the tool was run. The scorer
prints it next to the observed result so a wrong prediction is visible.

Like PMapper, the rules only REPORT problems, so "no hardened role flagged" proves nothing unless the
graph really contains the hardened roles and their policies. --control supplies that proof.
"""
import argparse
import json
import pathlib
import sys

# Written before running Cartography, from the rules' source. S5 is a role chain (sts:AssumeRole), which
# neither rule looks at; S2 needs iam:PassRole, which matches none of the Create/Attach/Put/Update/Add
# prefixes; S1, S3, S4 and S6 each hold an action that does match.
PREDICTED = {"S1": True, "S2": False, "S3": True, "S4": True, "S5": False, "S6": True}

HARDENED_PRINCIPALS_MIN = 11  # 10 roles + 1 user in terraform/hardened
HARDENED_START_ROLES_MIN = 6  # one start role per scenario, each with at least one policy statement


def load_json(text: str):
    """Parse JSON that may be preceded by log lines."""
    start = min((i for i in (text.find("["), text.find("{")) if i >= 0), default=-1)
    if start < 0:
        raise ValueError("no JSON found")
    obj, _ = json.JSONDecoder().raw_decode(text[start:])
    return obj


def collect(obj, rule_id=None, out=None):
    """Every finding as (rule_id, principal_name, {actions}), found by walking the JSON so the exact
    nesting of Cartography's output does not matter."""
    if out is None:
        out = []
    if isinstance(obj, dict):
        rule_id = obj.get("rule_id", rule_id)
        if "principal_name" in obj and "actions" in obj:
            out.append((rule_id, obj["principal_name"], {a for a in obj["actions"] if isinstance(a, str)}))
        for v in obj.values():
            collect(v, rule_id, out)
    elif isinstance(obj, list):
        for v in obj:
            collect(v, rule_id, out)
    return out


def score(findings, truth, hardened_prefix=""):
    by_principal = {}
    for rule, name, actions in findings:
        e = by_principal.setdefault(name, {"rules": set(), "actions": set()})
        e["rules"].add(rule)
        e["actions"] |= {a.lower() for a in actions}

    rows, known = [], set()
    for s in truth["scenarios"]:
        known.add(s["start_role"])
        known.update(s.get("also_escalating", []))
        e = by_principal.get(s["start_role"])
        key = s["key_action"].lower()
        flagged = e is not None
        found = flagged and key in e["actions"]
        rows.append({**s, "flagged": flagged, "found": found,
                     "rules": sorted(e["rules"]) if e else [],
                     "predicted": PREDICTED.get(s["id"])})
    hardened = sorted(n for n in by_principal if hardened_prefix and n.startswith(hardened_prefix))
    other = sorted(n for n in by_principal if n not in known and n not in hardened)
    vulnerable = [r for r in rows if r["iam_vulnerable"]]
    testable = [r for r in vulnerable if r["exploitable_here"] != "no"]
    return {
        "rows": rows, "hardened": hardened, "other": other,
        "found_all": sum(r["found"] for r in vulnerable), "total_all": len(vulnerable),
        "found_testable": sum(r["found"] for r in testable), "total_testable": len(testable),
    }


def control_status(control):
    """Does the graph contain the hardened roles AND their policies? Returns (status, detail)."""
    if not control:
        return "unverified", "no control file was supplied"
    try:
        p = int(control["hardened_principals"])
        s = int(control["hardened_start_roles_with_statements"])
    except (KeyError, TypeError, ValueError):
        return "unverified", "control file is missing its counts"
    if p >= HARDENED_PRINCIPALS_MIN and s >= HARDENED_START_ROLES_MIN:
        return "pass", f"the graph holds {p} hardened principals, {s} start roles with policy statements"
    return "fail", (f"the graph holds {p} hardened principals (need {HARDENED_PRINCIPALS_MIN}) and {s} start "
                    f"roles with policy statements (need {HARDENED_START_ROLES_MIN}): the sync is stale or partial")


def render(result, hardened_prefix, control, tool, note):
    out = ["# Cartography score", "", f"Tool: {tool}", "",
           "| ID | Technique | Predicted before running | Flagged | Found (flagged for the key action) | Rule(s) |",
           "|---|---|---|---|---|---|"]
    for r in result["rows"]:
        pred = "found" if r["predicted"] else "missed"
        flagged = "yes" if r["flagged"] else "no"
        found = "found" if r["found"] else "**missed**"
        if r["flagged"] and not r["found"]:
            found = "**missed** (flagged, but not for the key action)"
        out.append(f"| {r['id']} | {r['technique']} | {pred} | {flagged} | {found} | {', '.join(r['rules']) or '-'} |")
    wrong = [r["id"] for r in result["rows"] if r["predicted"] is not None and r["predicted"] != r["found"]]
    out += ["",
            f"- Found {result['found_all']} of {result['total_all']} scenarios whose IAM configuration is vulnerable.",
            f"- Found {result['found_testable']} of {result['total_testable']} when scenarios known to be unexploitable "
            "in this account are left out.",
            "- Predictions: " + ("all matched the result." if not wrong else
                                 "did NOT match for " + ", ".join(wrong) + ".")]
    if result["other"]:
        out.append(f"- Other principals flagged ({len(result['other'])}, listed for triage, not scored): "
                   + ", ".join(result["other"]))
    if hardened_prefix:
        status, detail = control_status(control)
        out += ["", f"## Hardened stack (principals named `{hardened_prefix}*`)", "",
                f"- Control, is the hardened stack in the graph: **{status}**. {detail}."]
        if status != "pass":
            out.append("- Without a passing control an empty result cannot be trusted, so no hardened claim is made.")
        elif result["hardened"]:
            out.append("- **Flagged hardened principals: " + ", ".join(result["hardened"]) + ".**")
        else:
            out.append("- No hardened principal is flagged. Because the control passed, the hardened roles were "
                       "in the graph and held none of the risky actions.")
    if note:
        out += ["", note]
    out.append("")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("rules_json", nargs="+", help="output of `cartography-rules run <rule> --output json`")
    ap.add_argument("--truth", default="scenarios/ground_truth.json")
    ap.add_argument("--control", help="JSON from analysis/cartography_control.py")
    ap.add_argument("--hardened-prefix", default="")
    ap.add_argument("--out")
    ap.add_argument("--tool", default="Cartography (built-in rules identity_administration_privileges and "
                                      "policy_administration_privileges; IAM data only)")
    ap.add_argument("--note", default="")
    a = ap.parse_args()

    findings = []
    for f in a.rules_json:
        try:
            findings += collect(load_json(pathlib.Path(f).read_text()))
        except ValueError as e:
            print(f"{f}: {e}", file=sys.stderr)
            return 2
    if not findings:
        print("no findings in the rule output; is this the right file, and did the IAM sync run?", file=sys.stderr)
        return 1

    truth = json.loads(pathlib.Path(a.truth).read_text())
    control = json.loads(pathlib.Path(a.control).read_text()) if a.control else None
    result = score(findings, truth, a.hardened_prefix)
    md = render(result, a.hardened_prefix, control, a.tool, a.note)
    if a.out:
        pathlib.Path(a.out).write_text(md)
        print(f"wrote {a.out}")
    else:
        print(md)
    if a.hardened_prefix and (result["hardened"] or control_status(control)[0] != "pass"):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
