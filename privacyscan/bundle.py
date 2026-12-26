# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Finds the programs in a built app by looking inside the files, and ties each one to the bundle that has to declare for it.

Apple's rule: "For each executable or dynamic library in an app that uses a required reason API, the bundle that includes
the executable or dynamic library needs to include a privacy manifest file that reports the API." So the search starts
from the programs, never from folder names, and nothing that runs can be passed over because of where it sits.
"""

from __future__ import annotations

import os
import plistlib
import stat
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import macho
from .rules import SWIFT_RUNTIME

MANIFEST = "PrivacyInfo.xcprivacy"
STARTS = (".app", ".appex", ".xpc", ".systemextension", ".dext")  # bundles that hold a program of their own, always
BUNDLES = STARTS + (".framework", ".bundle", ".plugin", ".kext", ".xctest")

Trouble = Tuple[str, str]  # (path, why it could not be read)
GONE = "it is a link to something that is not there"
AWAY = "it is a link to something outside the app"


@dataclass(eq=False)
class Bundle:
    path: str                                                # absolute
    around: Optional["Bundle"] = None                        # the bundle it sits in
    starts: bool = False                                     # it is there to be started, so it has to hold a program
    name: Optional[str] = None                               # the program its Info.plist names
    main: Optional[str] = None                               # the path of that program, when a file is there
    info_trouble: Optional[str] = None                       # why its Info.plist does not tell which program it needs
    programs: List[str] = field(default_factory=list)        # the programs it has to declare for
    runtime: List[str] = field(default_factory=list)         # Apple's Swift runtime files in it
    manifests: List[str] = field(default_factory=list)       # every privacy manifest in it, wherever it sits
    unreadable: List[Trouble] = field(default_factory=list)


@dataclass
class Folder:
    """What a folder holds that somebody could want checked."""

    tops: List[str] = field(default_factory=list)            # the outermost bundles
    loose: List[str] = field(default_factory=list)           # programs outside any bundle
    unreadable: List[Trouble] = field(default_factory=list)


def _info(bundle: str) -> Tuple[dict, Optional[str]]:
    """The bundle's Info.plist (empty when it has none), and what is wrong with it."""
    for place in ("Info.plist", "Contents/Info.plist", "Resources/Info.plist", "Versions/Current/Resources/Info.plist"):
        path = os.path.join(bundle, *place.split("/"))
        if os.path.isfile(path):
            try:
                with open(path, "rb") as f:
                    content = plistlib.load(f)
            except Exception as e:  # plistlib raises many kinds, and a damaged file is a finding, not a crash
                return {}, "its Info.plist cannot be read: %s" % (str(e) or type(e).__name__)
            return (content, None) if isinstance(content, dict) else ({}, "its Info.plist is not a dictionary")
    return {}, None


def _named(info: dict) -> Optional[str]:
    """The program an Info.plist names. In source code the name is still a blank for Xcode to fill in, which names nothing."""
    name = info.get("CFBundleExecutable")
    return name if isinstance(name, str) and name and "$(" not in name and "${" not in name else None


def _is_bundle(folder: str) -> bool:
    """A folder that Xcode builds as a bundle, or whose Info.plist names a program, whatever the folder is called."""
    if folder.lower().endswith(BUNDLES):
        return True
    has_info = any(os.path.isfile(os.path.join(folder, *place)) for place in (("Info.plist",), ("Contents", "Info.plist")))
    return has_info and _named(_info(folder)[0]) is not None


def _find_program(bundle: str, name: str) -> Optional[str]:
    """The path of the program called `name`. Accented letters can be written in two ways, so both are turned into one."""
    wanted = unicodedata.normalize("NFC", name)
    for place in ((), ("Contents", "MacOS"), ("Versions", "Current"), ("Versions", "A")):
        folder = os.path.join(bundle, *place)
        try:
            files = os.listdir(folder)
        except OSError:
            continue
        for file in files:
            path = os.path.join(folder, file)
            if unicodedata.normalize("NFC", file) == wanted and not os.path.isdir(path):
                return path
    return None


def _describe(b: Bundle) -> None:
    """Fills in which program the bundle is there for."""
    info, b.info_trouble = _info(b.path)
    b.name = _named(info)
    if b.name:
        b.main = _find_program(b.path, b.name)
    elif b.starts or b.path.lower().endswith(".framework"):  # by custom the program is called what the bundle is called
        b.main = _find_program(b.path, os.path.splitext(os.path.basename(b.path))[0])
    if b.starts and not b.name and not b.info_trouble:
        b.info_trouble = "it has no Info.plist that names its program"


def manifest_place(bundle: str, mac: bool) -> str:
    """Where Apple looks for the bundle's manifest, relative to it: at the top, or for Mac programs in a Resources folder."""
    if mac and os.path.isdir(os.path.join(bundle, "Contents")):
        return "Contents/Resources/" + MANIFEST
    if mac and os.path.isdir(os.path.join(bundle, "Versions")):
        current = os.path.join(bundle, "Versions", "Current")
        version = os.path.basename(os.path.realpath(current)) if os.path.isdir(current) else "A"
        return "Versions/%s/Resources/%s" % (version, MANIFEST)
    return MANIFEST


def look(folder: str) -> Folder:
    """What there is to check: the folder itself when it is a bundle, otherwise the outermost bundles inside it.

    Links are followed, each folder is visited once, and debug symbols and the Finder's own files in a zip are left out."""
    if _is_bundle(folder):
        return Folder([folder])
    out = Folder()
    met = {os.path.realpath(folder)}

    def stopped(error: OSError) -> None:
        out.unreadable.append((error.filename or folder, error.strerror or str(error)))

    for here, folders, files in os.walk(folder, onerror=stopped, followlinks=True):
        for name in sorted(folders):
            path = os.path.join(here, name)
            real = os.path.realpath(path)
            skip = name == "__MACOSX" or name.lower().endswith(".dsym") or real in met
            met.add(real)
            if not skip and _is_bundle(path):
                out.tops.append(path)
                skip = True
            if skip:
                folders.remove(name)
        folders.sort()
        for name in sorted(files):
            path = os.path.join(here, name)
            if name.lower().endswith(BUNDLES) and os.path.islink(path) and not os.path.exists(path):
                out.unreadable.append((path, GONE))
            elif name not in SWIFT_RUNTIME and os.path.isfile(path) and not os.path.islink(path):
                try:
                    if macho.may_run(path):
                        out.loose.append(path)
                except OSError:  # it is not part of any app, so nobody asked about it
                    pass
    out.tops.sort()
    return out


def contents(top: str) -> List[Bundle]:
    """The bundle at `top` and every bundle inside it, each with the programs it has to declare for, in a stable order."""
    first = Bundle(top, starts=top.lower().endswith(STARTS) or not top.lower().endswith(BUNDLES))
    around: Dict[str, Bundle] = {top: first}  # every folder, and the bundle it belongs to
    root = os.path.realpath(top)

    def stopped(error: OSError) -> None:
        folder = path = error.filename or top
        while folder not in around:
            folder = os.path.dirname(folder)
        around[folder].unreadable.append((path, error.strerror or str(error)))

    for here, folders, files in os.walk(top, onerror=stopped):
        folders.sort()
        if here != top:
            outer = around[os.path.dirname(here)]
            # The extension matters: the Contents folder of a Mac app has an Info.plist too.
            inside = os.path.splitext(here)[1] and _is_bundle(here)
            around[here] = Bundle(here, outer, here.lower().endswith(STARTS)) if inside else outer
        b = around[here]
        for path in (os.path.join(here, name) for name in folders + files):
            if os.path.islink(path):  # what it leads to is met on its own, unless that is somewhere else
                real = os.path.realpath(path)
                if not os.path.exists(path):
                    b.unreadable.append((path, GONE))
                elif real != root and not real.startswith(root + os.sep):
                    b.unreadable.append((path, AWAY))
        for name in sorted(files):
            path = os.path.join(here, name)
            try:
                if name.lower() == MANIFEST.lower():
                    b.manifests.append(path)
                elif not stat.S_ISREG(os.lstat(path).st_mode):
                    continue
                elif name in SWIFT_RUNTIME and os.path.basename(here) == "Frameworks":
                    b.runtime.append(path)
                elif macho.may_run(path) or (name.lower().endswith(".dylib") and not name.startswith("._")):
                    b.programs.append(path)
            except OSError as e:
                b.unreadable.append((path, e.strerror or str(e)))
    out = [first] + sorted({id(b): b for b in around.values() if b is not first}.values(), key=lambda b: b.path)
    for b in out:
        _describe(b)
    return out
