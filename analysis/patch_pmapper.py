#!/usr/bin/env python3
"""Patch the installed copy of PMapper 1.1.5 so it runs in this lab.

Run it with the virtual environment's own interpreter, after `pip install principalmapper`:

    .venv/bin/python analysis/patch_pmapper.py

It edits the copy inside the venv only, never the system Python, and it is safe to run twice.

Why each patch exists:
  1. python310: PMapper imports Mapping and MutableMapping from `collections`, where Python removed
     them in 3.10. They live in `collections.abc`.
  2. scp_login_profile: PMapper asks IAM whether each user has a console password
     (iam:GetLoginProfile) and crashes on any error except "NoSuchEntity". In this lab account an
     organization service control policy explicitly denies that call. The answer only fills in
     `active_password`, which none of the scenarios depend on, and the lab user has no console
     password anyway, so a denial is treated as "no password". The denial itself is not bypassed.
"""
import importlib.util
import pathlib
import sys

PATCHES = [
    (
        "python310",
        "util/case_insensitive_dict.py",
        "from collections import Mapping, MutableMapping, OrderedDict",
        "from collections import OrderedDict\nfrom collections.abc import Mapping, MutableMapping",
    ),
    (
        "scp_login_profile",
        "graphing/gathering.py",
        "if 'NoSuchEntity' in str(ex):",
        "if 'NoSuchEntity' in str(ex) or 'service control policy' in str(ex):",
    ),
]


def main() -> int:
    spec = importlib.util.find_spec("principalmapper")
    if spec is None or not spec.submodule_search_locations:
        print("principalmapper is not installed for this Python:", sys.executable, file=sys.stderr)
        return 1
    root = pathlib.Path(list(spec.submodule_search_locations)[0])
    print("package:", root)
    if ".venv" not in root.parts and "venv" not in "".join(root.parts):
        print("warning: this does not look like a virtual environment", file=sys.stderr)

    status = 0
    for name, rel, old, new in PATCHES:
        path = root / rel
        text = path.read_text()
        if new in text:
            print(f"  {name}: already applied")
        elif text.count(old) == 1:
            path.write_text(text.replace(old, new))
            print(f"  {name}: applied")
        else:
            print(f"  {name}: FAILED, expected one match of the original line, found {text.count(old)}", file=sys.stderr)
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
