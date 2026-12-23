#!/usr/bin/env python3
"""
sigma_match.py — Lightweight Sigma rule evaluator for CloudTrail lookup-events JSON.

Reads a Sigma rule (YAML) and a CloudTrail events file (from aws cloudtrail
lookup-events --output json), evaluates every detection condition, and reports
which events matched.

Usage:
    python3 sigma_match.py <rule.yml> <events.json> [--quiet] [--expect-caller SUBSTR]
                           [--allowlist allowlist.yml] [--max-other N]

Exit codes:
    0  — at least one event matched
    1  — no events matched
    2  — usage or parse error
    3  — matched, but more unrelated matches than --max-other allows

Supported Sigma features (the subset used by this project's rules):
    - detection: selection (single group, dict of field: value)
    - field|contains, |startswith, |endswith, |re modifiers
    - Multiple values per field (list → OR within the field)
    - condition: selection  (the simple single-group form)
    - condition: sel1 and sel2  / sel1 or sel2 / not sel1
    - condition: all of selection*  / any of selection*

CloudTrail event structure:
    lookup-events returns {"Events": [...]} where each item has a "CloudTrailEvent"
    key containing the full event as a JSON string.  This script parses that string
    and builds a merged flat dict for matching, so Sigma field paths like
    "requestParameters.policyArn" work as dot-notation traversal.
"""

import argparse
import fnmatch
import json
import re
import sys
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:
    sys.exit("pyyaml is required: pip install pyyaml")


# ---------------------------------------------------------------------------
# Field traversal
# ---------------------------------------------------------------------------

def get_nested(d: Any, path: str) -> Any:
    """Traverse a dict using dot-notation, e.g. 'requestParameters.policyArn'."""
    parts = path.split(".")
    current = d
    for part in parts:
        if isinstance(current, dict):
            current = current.get(part)
        else:
            return None
    return current


# ---------------------------------------------------------------------------
# Value matching
# ---------------------------------------------------------------------------

def matches_value(actual: Any, expected: Any, modifier: str = "") -> bool:
    """Return True if *actual* satisfies the *expected* constraint."""
    if actual is None:
        return False

    actual_str = str(actual)

    if isinstance(expected, list):
        # List of expected values → OR
        return any(_single_match(actual_str, str(e), modifier) for e in expected)
    return _single_match(actual_str, str(expected), modifier)


def _single_match(actual: str, expected: str, modifier: str) -> bool:
    if modifier == "contains":
        return expected.lower() in actual.lower()
    if modifier == "startswith":
        return actual.lower().startswith(expected.lower())
    if modifier == "endswith":
        return actual.lower().endswith(expected.lower())
    if modifier == "re":
        return bool(re.search(expected, actual, re.IGNORECASE))
    # No modifier → exact match (case-insensitive for string fields)
    return actual.lower() == expected.lower()


# ---------------------------------------------------------------------------
# Selection group matching
# ---------------------------------------------------------------------------

def match_selection_group(event: dict, selection: dict) -> bool:
    """All key-value pairs in *selection* must hold (AND logic within a group)."""
    for field_expr, expected in selection.items():
        parts = field_expr.split("|")
        field = parts[0]
        modifier = parts[1] if len(parts) > 1 else ""
        actual = get_nested(event, field)
        if not matches_value(actual, expected, modifier):
            return False
    return True


def evaluate_named_selection(event: dict, sel: Any) -> bool:
    """A named selection may be a dict (one group) or list of dicts (OR of groups)."""
    if isinstance(sel, dict):
        return match_selection_group(event, sel)
    if isinstance(sel, list):
        return any(
            match_selection_group(event, s) for s in sel if isinstance(s, dict)
        )
    return False


# ---------------------------------------------------------------------------
# Condition expression parser
# ---------------------------------------------------------------------------

def evaluate_condition(condition: str, results: dict[str, bool]) -> bool:
    """Parse and evaluate a Sigma condition expression against named-selection results."""
    cond = condition.strip()

    # all of <prefix>*  /  any of <prefix>*
    m = re.fullmatch(r"(all|any) of (\w+)\*?", cond)
    if m:
        op, prefix = m.group(1), m.group(2)
        matched_vals = [v for k, v in results.items() if k.startswith(prefix)]
        return all(matched_vals) if op == "all" else any(matched_vals)

    tokens = re.findall(r"[()]|and\b|or\b|not\b|\w+", cond, flags=re.IGNORECASE)
    result, pos = _parse_expr(tokens, results, 0)
    return result


def _parse_expr(tokens: list, results: dict, pos: int):
    lhs, pos = _parse_term(tokens, results, pos)
    while pos < len(tokens) and tokens[pos].lower() in ("and", "or"):
        op = tokens[pos].lower()
        pos += 1
        rhs, pos = _parse_term(tokens, results, pos)
        if op == "and":
            lhs = lhs and rhs
        else:
            lhs = lhs or rhs
    return lhs, pos


def _parse_term(tokens: list, results: dict, pos: int):
    if pos >= len(tokens):
        return False, pos
    tok = tokens[pos]
    if tok.lower() == "not":
        val, pos = _parse_term(tokens, results, pos + 1)
        return not val, pos
    if tok == "(":
        val, pos = _parse_expr(tokens, results, pos + 1)
        if pos < len(tokens) and tokens[pos] == ")":
            pos += 1
        return val, pos
    return results.get(tok, False), pos + 1


# ---------------------------------------------------------------------------
# CloudTrail event preprocessing
# ---------------------------------------------------------------------------

def preprocess_event(raw: dict) -> dict:
    """
    Build a matchable event dict by merging the lookup-events outer fields
    with the parsed CloudTrailEvent JSON string.

    After this call the event looks like a plain Python dict where paths such as
    'requestParameters.policyArn' or 'userIdentity.type' work via get_nested().
    """
    ct_raw = raw.get("CloudTrailEvent", "{}")
    try:
        ct = json.loads(ct_raw)
    except (json.JSONDecodeError, TypeError):
        ct = {}

    # Merge: start with outer lookup fields, then overwrite with parsed CT fields
    # (parsed CT is canonical; outer fields are convenience copies of a subset)
    event: dict = {
        "EventId": raw.get("EventId"),
        "EventName": raw.get("EventName"),
        "EventSource": raw.get("EventSource"),
        "Username": raw.get("Username"),
    }
    event.update(ct)
    return event


# ---------------------------------------------------------------------------
# Rule evaluation
# ---------------------------------------------------------------------------

def match_rule(event: dict, rule: dict) -> bool:
    """Return True if *event* matches the detection section of *rule*."""
    detection = rule.get("detection", {})
    condition = str(detection.get("condition", ""))

    # Evaluate all named selections
    results: dict[str, bool] = {}
    for name, sel in detection.items():
        if name == "condition":
            continue
        results[name] = evaluate_named_selection(event, sel)

    return evaluate_condition(condition, results)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def load_events(path: Path) -> list[dict]:
    with open(path) as f:
        raw = json.load(f)
    if isinstance(raw, dict) and "Events" in raw:
        return raw["Events"]
    if isinstance(raw, list):
        return raw
    return [raw]


def caller_of(m: dict) -> str:
    uid = m.get("userIdentity", {})
    return str(uid.get("arn", "")) if isinstance(uid, dict) else ""


def principal_of(m: dict) -> str:
    """The part of the caller ARN after the account ID, e.g. 'user/lab-operator' or
    'assumed-role/ManagedAccountAdmin/Account'. Allowlists match on this, so they never hold an
    account ID and cannot be satisfied by a longer, similar-looking name."""
    parts = caller_of(m).split(":", 5)
    return parts[5] if len(parts) == 6 else caller_of(m)


def load_allowlist(path: Path) -> list:
    """Glob patterns (fnmatch, case-sensitive) for principals expected to make a rule's change."""
    with open(path) as f:
        doc = yaml.safe_load(f) or {}
    patterns = doc.get("allow_callers", [])
    if not isinstance(patterns, list) or not all(isinstance(x, str) for x in patterns):
        raise ValueError("allow_callers must be a list of strings")
    return patterns


def is_allowlisted(m: dict, patterns: list) -> bool:
    who = principal_of(m)
    return any(fnmatch.fnmatchcase(who, pat) for pat in patterns)


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Evaluate one Sigma rule against CloudTrail lookup-events JSON.",
        epilog="Exit codes: 0 matched; 1 no match; 2 usage or parse error; 3 matched but unrelated "
               "matches exceed --max-other.",
    )
    ap.add_argument("rule")
    ap.add_argument("events")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--expect-caller", metavar="SUBSTR",
                    help="only count a match whose calling identity's ARN contains SUBSTR; other matches "
                         "are reported as 'unrelated'. Proves the ATTACK was detected, not just any event.")
    ap.add_argument("--allowlist", metavar="FILE",
                    help="YAML with allow_callers: principals expected to make this change. Their matches are "
                         "suppressed. Trade-off: an attacker who steals an allowlisted principal is not seen.")
    ap.add_argument("--max-other", type=int, metavar="N",
                    help="with --expect-caller: exit 3 if more than N unrelated matches remain after the allowlist")
    try:
        args = ap.parse_args()
    except SystemExit as e:
        return 2 if e.code else 0

    rule_path = Path(args.rule)
    events_path = Path(args.events)
    expect_caller = args.expect_caller

    try:
        with open(rule_path) as f:
            rule = yaml.safe_load(f)
    except Exception as e:
        print(f"ERROR loading rule {rule_path}: {e}")
        return 2

    try:
        raw_events = load_events(events_path)
    except Exception as e:
        print(f"ERROR loading events {events_path}: {e}")
        return 2

    patterns: list = []
    if args.allowlist:
        try:
            patterns = load_allowlist(Path(args.allowlist))
        except Exception as e:
            print(f"ERROR loading allowlist {args.allowlist}: {e}")
            return 2

    all_matches: list[dict] = []
    for raw in raw_events:
        event = preprocess_event(raw)
        if match_rule(event, rule):
            all_matches.append(event)

    suppressed = [m for m in all_matches if patterns and is_allowlisted(m, patterns)]
    matches = [m for m in all_matches if m not in suppressed]
    note = f"; {len(suppressed)} suppressed by allowlist" if suppressed else ""

    rule_title = rule.get("title", rule_path.stem)
    total = len(raw_events)

    if all_matches and not matches:
        # Every match came from an allowlisted principal. Say so: if one of them was the attacker,
        # that is the allowlist's blind spot, and silence here must not look like "nothing happened".
        print(f"[NO MATCH] {rule_title}")
        print(f"           {len(all_matches)}/{total} matched, all {len(suppressed)} from allowlisted principals")
        return 1

    if matches and expect_caller:
        attack_hits = [m for m in matches if expect_caller in caller_of(m)]
        other = len(matches) - len(attack_hits)
        if not attack_hits:
            print(f"[NO MATCH] {rule_title}")
            print(f"           {len(matches)}/{total} matched, but none from caller '{expect_caller}'{note}")
            return 1
        print(f"[MATCH]    {rule_title}")
        print(f"           {len(attack_hits)} from '{expect_caller}' "
              f"(+{other} unrelated matching event(s)) out of {total}{note}")
        if args.max_other is not None and other > args.max_other:
            print(f"           too noisy: {other} unrelated match(es), limit {args.max_other}")
            return 3
        return 0

    if matches:
        print(f"[MATCH]    {rule_title}")
        print(f"           {len(matches)}/{total} event(s) matched{note}")
        if not args.quiet:
            for m in matches:
                caller = caller_of(m) or m.get("Username", "?")
                print(f"           {m.get('eventTime', '?')}  "
                      f"{m.get('eventName', '?')}  "
                      f"caller={caller}")
        return 0

    print(f"[NO MATCH] {rule_title}")
    print(f"           0/{total} events matched")
    return 1


if __name__ == "__main__":
    sys.exit(main())
