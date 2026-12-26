# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Judges a built app: what each program in it uses, against the privacy manifest of the bundle that program ships in.

The answer is one of four. "pass" is only given when at least one program was read and nothing was left unread.
"unchecked" means part of the app, or all of it, could not be checked, which is never the same as a pass.
"""

from __future__ import annotations

import os
import plistlib
import re
import tempfile
import zipfile
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

from . import bundle as bundles
from . import macho
from .rules import APIS, CATEGORIES, CLASS, CONSTANT, FUNCTION, LIST_CHECKED, METHOD, PREFIX, REASONS

PASS = "pass"
FAIL = "fail"
UNCHECKED = "unchecked"      # some of it, or all of it, could not be checked
NOT_COVERED = "not-covered"  # only Mac programs, and Apple's rule does not name the Mac

# How serious a finding is.
PROBLEM = "problem"          # makes the answer "fail"
UNREAD = "unchecked"         # makes the answer "unchecked", unless something else fails
WARNING = "warning"          # worth a look; counts as a problem with strict=True
NOTE = "note"

USED = "used"
POSSIBLE = "possible"        # the name is there, but it may not be Apple's API
METHOD_NAME = "method name"  # which methods it calls could not be worked out, only what names it holds
OWN_METHOD_TOO = "method call, though the app also defines a method of that name"
NAMES = {api.name for api in APIS}

# "Describe the reasons your app or third-party SDK on iOS, iPadOS, tvOS, visionOS, or watchOS uses these APIs."
MAC = {"macOS", "Mac Catalyst"}
CODE = re.compile(r"[0-9A-Z]{4}\.[0-9]+")


@dataclass
class Use:
    name: str
    certainty: str                # USED or POSSIBLE
    seen_as: str                  # what in the program showed it
    categories: Tuple[str, ...]
    listed_by: str                # "apple", or "skeld" for a name Apple's page does not spell out


@dataclass
class Program:
    path: str
    platforms: List[str]
    covered: bool                 # False for Mac programs
    uses: List[Use]


@dataclass
class Bundle:
    path: str
    manifest: Optional[str]
    declared: Dict[str, List[str]] = field(default_factory=dict)  # category -> its reason codes
    programs: List[Program] = field(default_factory=list)


@dataclass
class Finding:
    type: str                     # a fixed word, listed in the README
    level: str                    # PROBLEM, UNREAD, WARNING or NOTE
    bundle: str
    message: str
    programs: List[str] = field(default_factory=list)
    categories: List[str] = field(default_factory=list)
    names: List[str] = field(default_factory=list)
    codes: List[str] = field(default_factory=list)


@dataclass
class Result:
    path: str
    verdict: str
    programs_checked: int         # programs that were read and that Apple's rule covers
    bundles: List[Bundle]
    findings: List[Finding]
    list_checked: str = LIST_CHECKED


class BadManifest(ValueError):
    pass


def _short(category: str) -> str:
    return category[len(PREFIX):] if category.startswith(PREFIX) else category


def uses(slices: Iterable[macho.Slice], defined: Iterable[str] = ()) -> List[Use]:
    """Every listed name found in the slices, in the order of the list. A sure sign in one slice wins over a doubtful one.

    `defined` are the methods that the programs of the same app define themselves."""
    found: Dict[str, Use] = {}

    def add(api, certainty: str, seen_as: str) -> None:
        if api.name not in found or (certainty == USED and found[api.name].certainty == POSSIBLE):
            found[api.name] = Use(api.name, certainty, seen_as, api.categories, api.listed_by)

    for s in slices:
        imports = {name[1:] if name.startswith("_") else name for name in s.imports}
        functions = {name.split("$", 1)[0] for name in imports}  # stat$INODE64 is stat; Swift names start with $ and drop out
        for api in APIS:
            if api.kind == FUNCTION:
                if api.name in functions:
                    add(api, USED, "imported function")
                continue  # the text "stat" is not a call
            if api.kind == CONSTANT and api.name in imports:
                add(api, USED, "imported constant")
            if api.kind == CLASS:
                if "OBJC_CLASS_$_" + api.name in imports:
                    add(api, USED, "imported class")
                if api.through and any(name.startswith(api.through) for name in imports):
                    add(api, USED, "SwiftUI's @AppStorage")
                if any("So%d%sC" % (len(api.name), api.name) in name for name in imports):
                    add(api, POSSIBLE, "named in a function it imports")
            if api.kind == METHOD:
                if s.called is None:
                    if api.name in s.names:
                        add(api, USED, METHOD_NAME)
                elif api.name in s.called:
                    if api.name not in s.defined and api.name not in defined:
                        add(api, USED, "method call")
                    elif any(way in s.called or "OBJC_CLASS_$_" + way in imports for way in api.reached_by):
                        add(api, USED, OWN_METHOD_TOO)
                    else:
                        add(api, POSSIBLE, "call to a method of that name, which the app defines itself")
            if api.name in s.names or api.name in s.texts:
                add(api, POSSIBLE, "text or a name of its own")
    return [found[api.name] for api in APIS if api.name in found]


def declared(manifest_path: str) -> Dict[str, List[str]]:
    """Category -> its declared reason codes (an empty list when it has none). Raises BadManifest when it cannot be used."""
    try:
        with open(manifest_path, "rb") as f:
            content = plistlib.load(f)
    except Exception as e:  # plistlib raises many kinds, and a damaged manifest is a finding, not a crash
        raise BadManifest(str(e) or type(e).__name__) from None
    entries = content.get("NSPrivacyAccessedAPITypes", []) if isinstance(content, dict) else None
    if not isinstance(entries, list):
        raise BadManifest("NSPrivacyAccessedAPITypes is not a list" if isinstance(content, dict) else "it is not a dictionary")
    out: Dict[str, List[str]] = {}
    for entry in entries:
        kind = entry.get("NSPrivacyAccessedAPIType") if isinstance(entry, dict) else None
        codes = entry.get("NSPrivacyAccessedAPITypeReasons", []) if isinstance(entry, dict) else None
        if not isinstance(kind, str) or not isinstance(codes, list) or not all(isinstance(c, str) for c in codes):
            raise BadManifest("an entry in NSPrivacyAccessedAPITypes is not a category with a list of reason codes")
        out.setdefault(kind, []).extend(codes)
    return out


@dataclass
class _Read:
    """One program that could be read."""

    path: str
    slices: List[macho.Slice]

    @property
    def covered(self) -> List[macho.Slice]:
        """The part Apple's rule is about: everything but the Mac."""
        return [s for s in self.slices if not s.platforms or not s.platforms <= MAC]


class _Scan:
    def __init__(self, base: str):
        self.base = base  # paths in the result are relative to this
        self.bundles: List[Bundle] = []
        self.findings: List[Finding] = []

    def rel(self, path: str) -> str:
        return os.path.relpath(path, self.base)

    def add(self, type_: str, level: str, bundle: str, message: str, **more) -> None:
        self.findings.append(Finding(type_, level, bundle, message, **more))

    def app(self, top: str) -> None:
        """One app, or a framework or extension on its own, with everything inside it."""
        start = len(self.findings)
        found = bundles.contents(top)
        read = [self.read(b) for b in found]  # all of them first, because one program can define what another calls
        mac = self.is_mac(found[0], read[0])
        defined = {name for programs in read for p in programs for s in p.slices for name in s.defined}
        others: Dict[int, List[str]] = {}
        for b in found:
            for path in b.manifests:
                if path == self.manifest(b, mac) and (b.programs or b is found[0]):
                    continue
                # A leftover: an SDK's resource folder, or a manifest in the wrong place. Offer it to the nearest bundle with a program.
                holder = b
                while holder.around and not holder.programs:
                    holder = holder.around
                others.setdefault(id(holder), []).append(path)
        for b, programs in zip(found, read):
            self.bundle(b, programs, mac, defined, others.get(id(b), []))
        if mac:
            for f in self.findings[start:]:
                f.level = NOTE
            self.add("not-covered", NOTE, self.rel(top), "Apple's rule covers iPhone, iPad, Apple TV, Apple Watch and Vision Pro. This is built "
                     "for the Mac, so what it uses does not have to be declared")

    def read(self, b: bundles.Bundle) -> List[_Read]:
        """The bundle's programs, read. Everything that is missing or cannot be read becomes a finding."""
        path = self.rel(b.path)
        out: List[_Read] = []

        def unread(file: str, why: object) -> None:
            self.add("unreadable", UNREAD, path, "%s could not be read: %s" % (self.rel(file), why), programs=[self.rel(file)])

        for file, why in b.unreadable:
            unread(file, why)
        blocked = {file for file, _ in b.unreadable}
        main = os.path.realpath(b.main) if b.main else None
        files = list(b.programs)
        if main and b.main not in blocked and main not in map(os.path.realpath, files + sorted(blocked)):
            files.append(main)  # it does not look like a program, and reading it says why
        for file in files:
            is_main = os.path.realpath(file) == main
            try:
                slices = [s for s in macho.read(file) if s.filetype in macho.PROGRAM_TYPES]
            except macho.StaticLibrary as e:
                if is_main and not b.starts:
                    self.add("static-library", NOTE, path, "%s was left out: %s" % (self.rel(file), e), programs=[self.rel(file)])
                elif is_main:
                    unread(file, e)
                continue
            except (macho.NotMachO, OSError) as e:
                unread(file, e)
                continue
            if is_main and not any(s.filetype == macho.MH_EXECUTE or not b.starts for s in slices):
                unread(file, "it is not a program that can be started")
            for s in slices:  # keep only what is asked about: a large program holds a great deal of text
                s.names &= NAMES
                s.texts &= NAMES
                s.defined &= NAMES
            if slices:
                out.append(_Read(file, slices))
        if b.info_trouble:
            self.add("info-unreadable", UNREAD, path, "A missing program would go unnoticed, because %s" % b.info_trouble)
        if not b.main and (b.name or (b.path.lower().endswith(".framework") and not b.programs)):
            missing = "Its Info.plist names the program %s, which is not there" % b.name if b.name else "It has no program, and no Info.plist that names one"
            if b.starts:
                self.add("program-missing", UNREAD, path, missing)
            else:
                self.add("program-missing", NOTE, path, missing + ". Xcode leaves it out when a static framework is embedded, and "
                         "its code is then checked as part of the app")
        return out

    def is_mac(self, b: bundles.Bundle, programs: List[_Read]) -> bool:
        """True when the app is a Mac app, going by the program it starts with. Apple's rule is then about nothing in it."""
        main = os.path.realpath(b.main) if b.main else None
        if main or b.starts:
            programs = [p for p in programs if os.path.realpath(p.path) == main]
        elif self.unread(b):
            return False
        return bool(programs) and not any(p.covered for p in programs)

    def unread(self, b: bundles.Bundle) -> bool:
        return any(f.level == UNREAD and f.bundle == self.rel(b.path) for f in self.findings)

    def manifest(self, b: bundles.Bundle, mac: bool) -> Optional[str]:
        """The manifest Apple looks at for this bundle."""
        path = os.path.join(b.path, *bundles.manifest_place(b.path, mac).split("/"))
        return path if path in b.manifests else None

    def bundle(self, b: bundles.Bundle, programs: List[_Read], mac: bool, defined: Set[str], others: List[str]) -> None:
        path = self.rel(b.path)
        manifest = self.manifest(b, mac)
        if not programs and not manifest and b.around and not any(f.bundle == path for f in self.findings):
            return  # a folder of resources
        report = Bundle(path, self.rel(manifest) if manifest else None)
        self.bundles.append(report)
        for p in programs:
            covered = [] if mac else p.covered
            report.programs.append(Program(self.rel(p.path), sorted({x for s in p.slices for x in s.platforms}), bool(covered),
                                           uses(covered or p.slices, defined)))
        if b.runtime:
            self.add("apple-runtime", NOTE, path, "Apple's own Swift runtime files were left out: %s"
                     % ", ".join(os.path.basename(p) for p in b.runtime), programs=[self.rel(p) for p in b.runtime])
        if manifest:
            try:
                report.declared = declared(manifest)
            except BadManifest as e:
                self.add("manifest-unreadable", PROBLEM, path, "%s cannot be used: %s" % (report.manifest, e))
                return
        if mac:
            return
        judged = [p for p in report.programs if p.covered]
        if programs and not judged:
            self.add("not-covered", NOTE, path, "It holds only Mac programs, which Apple's rule is not about", programs=[p.path for p in report.programs])
        self.compare(report, os.path.join(path, bundles.MANIFEST), judged, others)
        self.declarations(report, judged, self.unread(b))

    def compare(self, report: Bundle, where: str, covered: List[Program], others: List[str]) -> None:
        """Every use against what the bundle declares. `where` is the manifest it belongs in, `others` are manifests elsewhere."""
        told: Set[Tuple[str, ...]] = set()  # no "may be used" for a category that is already reported as used
        for certainty in (USED, POSSIBLE):
            open_uses = [(p, u) for p in covered for u in p.uses if u.certainty == certainty and u.categories not in told
                         and not any(c in report.declared for c in u.categories)]
            groups: Dict[Tuple[str, ...], List[Tuple[Program, Use]]] = {}
            for p, u in open_uses:
                if len(u.categories) == 1:
                    groups.setdefault(u.categories, []).append((p, u))
            for p, u in open_uses:  # a name under two categories joins one that has to be declared anyway
                if len(u.categories) > 1:
                    home = next(((c,) for c in u.categories if (c,) in groups), u.categories)
                    groups.setdefault(home, []).append((p, u))
            for categories in sorted(groups):
                self.undeclared(report, where, certainty, categories, groups[categories], others)
            told = set(groups)

    def undeclared(self, report: Bundle, where: str, certainty: str, categories: Tuple[str, ...], found: List[Tuple[Program, Use]],
                   others: List[str]) -> None:
        names = sorted({u.name for _, u in found})
        programs = sorted({p.path for p, _ in found})
        what = " or ".join(categories)
        if certainty == USED:
            message = "%s is used (%s) but not declared in %s%s" % (what, ", ".join(names), where, "" if report.manifest else ", which does not exist")
            if any(u.seen_as in (METHOD_NAME, OWN_METHOD_TOO) for _, u in found):
                message += ". If this is a method of the app's own with the same name, it needs no declaration"
        else:
            message = "%s may be used: %s. Declare it in %s only if the app really uses Apple's" % (
                what, "; ".join(sorted({"%s (%s)" % (u.name, u.seen_as) for _, u in found})), where)
        for other in others:
            try:
                codes = {c: codes for c, codes in declared(other).items() if c in categories}
            except BadManifest:
                continue
            for category in sorted(codes):
                message += ". %s declares it (%s), but Apple may not count a declaration there: copy it into %s" % (
                    self.rel(other), ", ".join(codes[category]) or "no reason code", where)
        self.add("undeclared" if certainty == USED else "possibly-undeclared", PROBLEM if certainty == USED else WARNING, report.path,
                 message, programs=programs, categories=list(categories), names=names,
                 codes=sorted({code for c in categories for code in REASONS[c]}))

    def declarations(self, report: Bundle, covered: List[Program], failed_reads: bool) -> None:
        """What the manifest itself gets wrong, and what it declares that was not seen."""
        path = report.path
        known = {code: c for c in CATEGORIES for code in REASONS[c]}
        seen = {c for p in covered for u in p.uses for c in u.categories}
        for category in sorted(report.declared):
            codes = report.declared[category]
            if category not in REASONS:
                if category.startswith(PREFIX):
                    self.add("unknown-category", WARNING, path, "%s is not on Apple's list as of %s. It may be new, or misspelled"
                             % (category, LIST_CHECKED), categories=[category])
                else:
                    self.add("not-a-category", PROBLEM, path, "%s is not a required reason API category" % category, categories=[category])
                continue
            if not codes:
                self.add("no-reason", PROBLEM, path, "%s is declared with no reason code" % category, categories=[category],
                         codes=sorted(REASONS[category]))
            confirmed = any(code in REASONS[category] for code in codes)
            for code in codes:
                if code in REASONS[category]:
                    continue
                if code in known:
                    self.add("wrong-reason", PROBLEM, path, "%s is a reason for %s, not for %s" % (code, _short(known[code]), category),
                             categories=[category], codes=[code])
                elif not CODE.fullmatch(code):
                    self.add("wrong-reason", PROBLEM, path, "%s: \"%s\" is not a reason code; they look like %s"
                             % (category, code, sorted(REASONS[category])[0]), categories=[category], codes=[code])
                else:
                    close = [k for k in REASONS[category] if k[:4] == code[:4]]
                    self.add("unknown-reason", WARNING if confirmed else UNREAD, path, "%s: %s is not on Apple's list as of %s. It may be "
                             "new, or misspelled%s" % (category, code, LIST_CHECKED, " (did you mean %s?)" % close[0] if close else ""),
                             categories=[category], codes=[code])
            if covered and not failed_reads and category not in seen:
                self.add("not-seen", NOTE, path, "%s is declared, and no name for it was found. That is fine if it is reached through "
                         "one of Apple's frameworks" % category, categories=[category])


def _verdict(findings: List[Finding], programs: List[Program], strict: bool) -> str:
    levels = {f.level for f in findings}
    if PROBLEM in levels or (strict and WARNING in levels):
        return FAIL
    if UNREAD in levels or not programs:
        return UNCHECKED
    return PASS if any(p.covered for p in programs) else NOT_COVERED


def _scan_folder(folder: str, shown: str, strict: bool) -> Result:
    held = bundles.look(folder)
    run = _Scan(os.path.dirname(held.tops[0]) if len(held.tops) == 1 else folder)
    for top in held.tops:
        run.app(top)
    for path, why in held.unreadable:
        run.add("unreadable", UNREAD, ".", "%s could not be read: %s" % (os.path.relpath(path, folder), why), programs=[os.path.relpath(path, folder)])
    programs = [p for b in run.bundles for p in b.programs]
    loose = [os.path.relpath(path, folder) for path in held.loose]
    if loose and held.tops:
        run.add("outside-app", NOTE, ".", "Left out, because no app holds them: %s%s"
                % (", ".join(loose[:3]), " and %d more" % (len(loose) - 3) if len(loose) > 3 else ""), programs=loose)
    if not held.tops:
        run.add("nothing-to-check", UNREAD, ".", "There is no app, framework or extension in it", programs=loose)
    elif not programs and not any(f.level == UNREAD for f in run.findings):
        run.add("nothing-to-check", UNREAD, run.rel(held.tops[0]), "No program was found in it")
    return Result(shown, _verdict(run.findings, programs, strict), sum(p.covered for p in programs), run.bundles, run.findings)


def _nothing(shown: str, message: str) -> Result:
    return Result(shown, UNCHECKED, 0, [], [Finding("nothing-to-check", UNREAD, ".", message)])


def _unpack(archive: str, folder: str) -> None:
    with zipfile.ZipFile(archive) as z:
        for member in z.infolist():
            if not member.flag_bits & 0x800:  # not marked as UTF-8, so Python took it for an old DOS name. Apple's tools never mark it
                try:
                    member.filename = member.filename.encode("cp437").decode("utf-8")
                except UnicodeError:
                    pass
            z.extract(member, folder)


def scan(path: str, strict: bool = False) -> Result:
    """Checks an app, framework or extension, an Xcode archive, an .ipa file, or a folder that holds any of those.

    With strict=True, warnings count as problems."""
    if os.path.isdir(path):
        return _scan_folder(os.path.abspath(path), path, strict)
    if not os.path.exists(path):
        return _nothing(path, "There is nothing at this path")
    if not zipfile.is_zipfile(path):
        return _nothing(path, "It is not an app, an Xcode archive or an .ipa file")
    with tempfile.TemporaryDirectory(prefix="privacyscan-") as unpacked:
        try:
            _unpack(path, unpacked)
        except Exception as e:  # a damaged archive raises many kinds, and that is an answer, not a crash
            return _nothing(path, "It could not be unpacked: %s" % (str(e) or type(e).__name__))
        return _scan_folder(unpacked, path, strict)
