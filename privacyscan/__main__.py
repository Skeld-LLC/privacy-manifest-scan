# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""privacyscan path/to/App.app [--json] [--strict]

Exit 0: everything found is declared, or it is a Mac app, which Apple's rule does not name.
Exit 1: a problem was found.
Exit 2: it could not be checked, or not all of it. This is never a pass.
"""

from __future__ import annotations

import argparse
import json
import sys
import traceback
from dataclasses import asdict
from typing import List, Optional

from . import __version__
from .rules import LIST_CHECKED, REASONS
from .scan import FAIL, NOT_COVERED, NOTE, PASS, PROBLEM, UNCHECKED, UNREAD, WARNING, Result, scan

EXIT = {PASS: 0, NOT_COVERED: 0, FAIL: 1, UNCHECKED: 2}
JSON_FORMAT = 1  # goes up when a field is renamed or removed, or changes meaning
LABEL = {PROBLEM: "FAIL", UNREAD: "NOT CHECKED", WARNING: "look", NOTE: "note"}


def as_json(result: Result) -> str:
    return json.dumps(dict({"tool": "privacyscan", "version": __version__, "format": JSON_FORMAT}, **asdict(result)), indent=2)


def _count(n: int, thing: str) -> str:
    return "%d %s%s" % (n, thing, "" if n == 1 else "s")


def as_text(result: Result, strict: bool = False) -> str:
    lines: List[str] = []
    for b in result.bundles:
        lines.append("%s  (manifest: %s)" % (b.path, b.manifest or "none"))
        for p in b.programs:
            lines.append("   %s%s" % (p.path, "  [%s]" % ", ".join(p.platforms) if p.platforms else ""))
            for u in p.uses:
                lines.append("      %s %s (%s%s)" % ("uses" if u.certainty == "used" else "may use", u.name, u.seen_as,
                                                    "" if u.listed_by == "apple" else "; not on Apple's page by this name"))
        _findings(lines, [f for f in result.findings if f.bundle == b.path])
    shown = {b.path for b in result.bundles}
    _findings(lines, [f for f in result.findings if f.bundle not in shown])
    lines.append(_last_line(result, strict))
    lines.append("Checked against Apple's list as of %s. privacyscan %s" % (LIST_CHECKED, __version__))
    return "\n".join(lines)


def _findings(lines: List[str], findings) -> None:
    for f in findings:
        lines.append("   %s: %s" % (LABEL[f.level], f.message))
        if f.type in ("undeclared", "no-reason"):
            lines.append("      Reason codes to choose from:")
            for category in f.categories:
                lines += ["         %s  %s" % (code, text) for code, text in REASONS[category].items()]


def _last_line(result: Result, strict: bool) -> str:
    warnings = sum(f.level == WARNING for f in result.findings)
    look = "" if not warnings else " %s to look at above." % _count(warnings, "thing")
    programs = _count(result.programs_checked, "program")
    if result.verdict == PASS:
        return "PASS: %s checked, and every required reason API found is declared.%s" % (programs, look)
    if result.verdict == NOT_COVERED:
        return "NOT COVERED: only Mac programs were found, and Apple's rule does not name the Mac."
    unread = sum(f.level == UNREAD for f in result.findings)
    if result.verdict == UNCHECKED:
        return "NOT CHECKED: %s This is not a pass." % ("nothing could be checked." if not result.programs_checked else
                                                        "%s checked, but not everything could be." % programs)
    problems = sum(f.level == PROBLEM or (strict and f.level == WARNING) for f in result.findings)
    return "FAILED: %s in %s checked.%s" % (_count(problems, "problem"), programs, " Not everything could be checked." if unread else "")


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="privacyscan", description="Check a built app's required reason API use against its privacy manifests.",
                                epilog="Exit 0: nothing wrong. Exit 1: a problem was found. Exit 2: it could not all be checked.")
    p.add_argument("path", help="an .app, .framework or .appex, an .xcarchive, an .ipa, or a folder that holds one")
    p.add_argument("--json", action="store_true", help="print the result as JSON")
    p.add_argument("--strict", action="store_true", help="fail on warnings too: possible uses, and codes that are not on the list")
    p.add_argument("--version", action="version", version="privacyscan %s, Apple's list as of %s" % (__version__, LIST_CHECKED))
    args = p.parse_args(argv)
    try:
        result = scan(args.path, strict=args.strict)
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(errors="backslashreplace")  # an app's name can hold letters the terminal cannot show
        print(as_json(result) if args.json else as_text(result, args.strict))
    except Exception:  # a crash must not look like "a problem was found", which is Python's own exit code
        traceback.print_exc()
        print("NOT CHECKED: privacyscan itself failed. This is not a pass.", file=sys.stderr)
        return EXIT[UNCHECKED]
    return EXIT[result.verdict]


if __name__ == "__main__":
    sys.exit(main())
