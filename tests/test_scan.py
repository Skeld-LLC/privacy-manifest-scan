# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""The judgment: made-up apps, and what the scanner says about each. Runs on Linux and on a Mac."""

import contextlib
import io
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

import privacyscan
from privacyscan import macho, rules
from privacyscan.__main__ import main
from privacyscan.scan import FAIL, NOT_COVERED, PASS, UNCHECKED, scan
from tests.apps import APP_STORAGE, bundle, manifest, program, universal, write

CLEAN = program(["_puts"], ["hello"])
STAT = program(["_stat"], ["hello"])
FILES = manifest(FileTimestamp=["C617.1"])
LIBRARY = b"!<arch>\n" + b"x" * 60


def library(*args, **more):
    return program(*args, filetype=macho.MH_DYLIB, **more)


class Apps(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="privacyscan-tests-")
        self.addCleanup(shutil.rmtree, self.root)

    def at(self, *path):
        return os.path.join(self.root, *path)

    def app(self, name="App.app", data=CLEAN, privacy=None, **more):
        return bundle(self.at(*name.split("/")), data, privacy, **more)

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    def check(self, path, verdict, *types, strict=False):
        """The verdict, and exactly these finding types (notes left out)."""
        result = scan(path, strict=strict)
        self.assertEqual((result.verdict, sorted(f.type for f in result.findings if f.level != "note")), (verdict, sorted(types)),
                         [f.message for f in result.findings])
        return result

    def message(self, result, type_):
        return next(f.message for f in result.findings if f.type == type_)


class NothingCheckedIsNeverAPass(Apps):
    def test_wrong_places(self):
        os.makedirs(self.at("empty"))
        self.check(self.at("empty"), UNCHECKED, "nothing-to-check")
        self.check(self.at("nowhere"), UNCHECKED, "nothing-to-check")
        self.check(write(self.at("notes.txt"), b"hello"), UNCHECKED, "nothing-to-check")
        self.check(write(self.at("fake.ipa"), b"PK\x05\x06 damaged"), UNCHECKED, "nothing-to-check")
        for path in ("empty", "nowhere", "notes.txt"):
            code, out, _ = self.run_main(self.at(path))
            self.assertEqual(code, 2)
            self.assertNotIn("PASS", out)

    def test_archive_ipa_and_the_folder_around_an_app(self):
        self.app("My.xcarchive/Products/Applications/My.app", STAT)
        write(self.at("My.xcarchive/dSYMs/My.app.dSYM/Contents/Resources/DWARF/My"), program(["_statfs"], filetype=0xA))
        write(self.at("My.xcarchive/SwiftSupport/iphoneos/libswiftFoundation.dylib"), program(["_statfs"]))
        for path in ("My.xcarchive", "My.xcarchive/Products/Applications"):
            result = self.check(self.at(path), FAIL, "undeclared")
            self.assertEqual([b.path for b in result.bundles], ["My.app"])
        self.app("ipa/Payload/My.app", STAT)
        self.check(self.at("ipa"), FAIL, "undeclared")
        with zipfile.ZipFile(self.at("My.ipa"), "w") as z:
            for name in ("Info.plist", "My"):
                z.write(self.at("ipa/Payload/My.app", name), "Payload/My.app/" + name)
        result = self.check(self.at("My.ipa"), FAIL, "undeclared")
        self.assertEqual((result.path, result.bundles[0].path), (self.at("My.ipa"), "My.app"))

    def test_a_program_that_is_missing_or_damaged(self):
        self.check(self.app("Gone.app", None), UNCHECKED, "program-missing")
        self.check(self.app("Text.app", b"not a program"), UNCHECKED, "unreadable")
        self.check(self.app("Cut.app", STAT[:200]), UNCHECKED, "unreadable")
        self.check(self.app("Locked.app", program(encrypted=True)), UNCHECKED, "unreadable")
        self.check(self.app("Object.app", program(filetype=macho.MH_OBJECT)), UNCHECKED, "unreadable")
        self.check(self.app("Library.app", library()), UNCHECKED, "unreadable")
        self.check(self.app("Static.app", LIBRARY), UNCHECKED, "unreadable")

    def zipped(self, name, files, marked=True):
        """An archive of the given files. Apple's tools do not mark names as UTF-8, and Python always does."""
        path = self.at(name)
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
            for file, data in files.items():
                z.writestr(file, data)
        if not marked:
            with open(path, "rb") as f:
                data = bytearray(f.read())
            for start, flags in ((b"PK\3\4", 6), (b"PK\1\2", 8)):
                at = data.find(start)
                while at >= 0:
                    data[at + flags + 1] &= ~0x08
                    at = data.find(start, at + 4)
            write(path, bytes(data))
        return path

    def test_how_apple_tools_write_archives(self):
        self.assertNotEqual("Caf\u00e9", "Cafe\u0301")
        for composed, marked in ((True, True), (True, False), (False, False)):  # é as one letter, or as an e with an accent
            info = plistlib.dumps({"CFBundleExecutable": "Caf\u00e9"})
            name = "Caf\u00e9" if composed else "Cafe\u0301"
            files = {"Payload/%s.app/Info.plist" % name: info, "Payload/%s.app/%s" % (name, name): CLEAN, "__MACOSX/Payload/._%s.app" % name: b"\0\5\x16\7"}
            result = self.check(self.zipped("My.ipa", files, marked), PASS)
            self.assertEqual(result.bundles[0].path, name + ".app")

    def test_a_damaged_archive(self):
        path = self.zipped("My.ipa", {"Payload/App.app/App": STAT * 50})
        with open(path, "r+b") as f:
            f.seek(60)
            f.write(b"\xff" * 20)
        self.check(path, UNCHECKED, "nothing-to-check")

    def test_everything_in_a_folder_is_looked_at(self):
        self.app("Payload/One.app", CLEAN)
        self.app("Two.app", STAT)
        self.app("deep/down/Three", STAT)
        result = self.check(self.root, FAIL, "undeclared", "undeclared")
        self.assertEqual([b.path for b in result.bundles], ["Payload/One.app", "Two.app", "deep/down/Three"])

    def test_programs_outside_any_app_are_named(self):
        self.app("App.app", CLEAN)
        for name in ("libone.dylib", "libtwo.dylib", "more/libthree.dylib", "more/tool"):
            write(self.at(name), library(["_stat"]))
        write(self.at("part.o"), program(["_stat"], filetype=macho.MH_OBJECT))
        [note] = self.check(self.root, PASS).findings
        self.assertEqual((note.type, note.programs), ("outside-app", ["libone.dylib", "libtwo.dylib", "more/libthree.dylib", "more/tool"]))
        self.assertIn("and 1 more", note.message)
        shutil.rmtree(self.at("App.app"))
        self.check(self.root, UNCHECKED, "nothing-to-check")

    def test_an_app_by_another_name(self):
        app = self.app("Renamed", STAT)
        self.app("Renamed/PlugIns/Widget.appex", CLEAN)
        self.app("Renamed/Plugin.custom", STAT, FILES)
        result = self.check(app, FAIL, "undeclared")
        self.assertEqual([b.path for b in result.bundles], ["Renamed", "Renamed/PlugIns/Widget.appex", "Renamed/Plugin.custom"])
        os.remove(self.at("Renamed/Renamed"))
        self.check(app, UNCHECKED, "program-missing")
        source = self.at("source")
        write(os.path.join(source, "Info.plist"), plistlib.dumps({"CFBundleExecutable": "$(EXECUTABLE_NAME)"}))
        self.check(source, UNCHECKED, "nothing-to-check")

    @unittest.skipIf(not hasattr(os, "geteuid") or os.geteuid() == 0, "the administrator can open everything")
    def test_a_folder_that_cannot_be_opened(self):
        self.app("App.app", CLEAN)
        self.app("locked/Other.app", STAT)
        self.app("App.app/Frameworks/Kit.framework", CLEAN)
        for locked, where in (("locked", self.root), ("App.app/Frameworks", self.at("App.app"))):
            os.chmod(self.at(locked), 0)
            try:
                self.check(where, UNCHECKED, "unreadable")
            finally:
                os.chmod(self.at(locked), 0o755)

    def test_one_program_that_was_read_does_not_make_up_for_another(self):
        host = self.app("Host.app", CLEAN)
        self.app("Host.app/PlugIns/Widget.appex", None)
        self.check(host, UNCHECKED, "program-missing")
        for place, data in {"Frameworks/libempty.dylib": b"", "Frameworks/libdamaged.dylib": b"\0" * 8 + STAT[8:], "PlugIns/Widget.appex/Widget": b"text",
                            "Frameworks/Kit.framework/Kit": b"garbage"}.items():
            shutil.rmtree(self.at("App.app"), ignore_errors=True)
            app = self.app("App.app", CLEAN)
            if ".appex" in place:
                self.app("App.app/PlugIns/Widget.appex", None)
            write(os.path.join(app, place), data)
            self.check(app, UNCHECKED, "unreadable")

    def test_an_info_plist_that_does_not_say_which_program_it_needs(self):
        for info in (None, b"garbage", plistlib.dumps([]), plistlib.dumps({"CFBundleName": "App"}), plistlib.dumps({"CFBundleExecutable": 5})):
            shutil.rmtree(self.at("App.app"), ignore_errors=True)
            app = self.app("App.app", STAT, info=False)
            if info is not None:
                write(os.path.join(app, "Info.plist"), info)
            self.check(app, FAIL, "info-unreadable", "undeclared")
            write(os.path.join(app, "App"), b"damaged")
            write(os.path.join(app, "Frameworks/libfoo.dylib"), library())
            self.check(app, UNCHECKED, "info-unreadable", "unreadable")

    def test_links_out_of_the_app(self):
        for target, types in {"../../out/Kit.framework": ["unreadable"], "../../out/Kit.framework/Kit": ["unreadable"], "nowhere": ["unreadable"],
                              "Real.framework": []}.items():
            shutil.rmtree(self.root)
            app = self.app("App.app", CLEAN)
            self.app("out/Kit.framework", STAT)
            self.app("App.app/Frameworks/Real.framework", CLEAN)
            os.symlink(target, self.at("App.app/Frameworks/Linked.framework"))
            self.check(app, UNCHECKED if types else PASS, *types)

    def test_links_in_the_folder_around_an_app(self):
        self.app("out/deep/App.app", STAT)
        self.app("around/Kit.framework", CLEAN)
        for link, target in {"App.app": "../out/deep/App.app", "out": "../out", "round": ".."}.items():
            os.symlink(target, self.at("around", link))
            result = self.check(self.at("around"), FAIL, "undeclared")
            self.assertEqual(result.programs_checked, 2)
        os.symlink("nowhere", self.at("around/Gone.app"))
        self.check(self.at("around"), FAIL, "undeclared", "unreadable")

    def test_a_file_that_cannot_be_opened(self):
        app = self.app("App.app", STAT, FILES)
        real = open

        def refuse(path, *args, **kwargs):
            if str(path).endswith("App.app/App"):
                raise PermissionError(13, "Permission denied")
            return real(path, *args, **kwargs)

        with mock.patch("builtins.open", refuse):
            self.check(app, UNCHECKED, "unreadable")

    def test_a_problem_outranks_what_was_not_read_but_both_are_told(self):
        app = self.app("App.app", STAT)
        write(os.path.join(app, "Frameworks", "libcut.dylib"), STAT[:100])
        self.check(app, FAIL, "undeclared", "unreadable")
        code, out, _ = self.run_main(app)
        self.assertEqual(code, 1)
        self.assertIn("Not everything could be checked", out)

    def test_an_embedded_static_framework_without_its_program_is_fine(self):
        app = self.app("App.app", CLEAN)
        self.app("App.app/Frameworks/Kit.framework", None, FILES)
        self.check(app, PASS)
        self.app("App.app/Frameworks/Kit.framework", LIBRARY, FILES)
        self.assertIn("static-library", [f.type for f in self.check(app, PASS).findings])
        shutil.rmtree(self.at("App.app/Frameworks/Kit.framework"))
        write(self.at("App.app/Frameworks/Kit.framework/notes.txt"), b"hello")
        self.assertEqual([f.type for f in self.check(app, PASS).findings], ["program-missing"])
        self.app("App.app/Frameworks/Kit.framework", LIBRARY, FILES)
        self.check(self.at("App.app/Frameworks/Kit.framework"), UNCHECKED, "nothing-to-check")

    def test_static_libraries_and_finder_files_in_an_app_are_nothing_to_worry_about(self):
        app = self.app("App.app", CLEAN)
        for name, data in {"libthin.a": LIBRARY, "libboth.a": universal(LIBRARY, LIBRARY), "Frameworks/libstatic.dylib": LIBRARY,
                           "Frameworks/._libfoo.dylib": b"\0\x05\x16\x07"}.items():
            write(os.path.join(app, name), data)
        self.assertEqual(self.check(app, PASS).findings, [])

    def test_a_crash_in_the_scanner_is_not_a_failed_app(self):
        with mock.patch("privacyscan.__main__.scan", side_effect=RuntimeError("bug")):
            code, out, err = self.run_main(self.app())
        self.assertEqual((code, out), (2, ""))
        self.assertIn("not a pass", err)
        with mock.patch("privacyscan.__main__.as_text", side_effect=UnicodeError("bug")):
            self.assertEqual(self.run_main(self.app())[0], 2)


class EveryProgramIsChecked(Apps):
    def test_every_place_a_program_can_sit(self):
        places = ("Watch/Watch.app", "AppClips/Clip.app", "PlugIns/Widget.appex", "Frameworks/Kit.framework", "XPCServices/Helper.xpc",
                  "PlugIns/Widget.appex/Frameworks/Kit.framework", "Extensions/Driver.dext", "SDK_SDK.bundle")
        for place in places:
            shutil.rmtree(self.at("App.app"), ignore_errors=True)
            app = self.app("App.app", STAT, FILES)
            self.app("App.app/PlugIns/Widget.appex", CLEAN)
            self.app("App.app/" + place, STAT)
            result = self.check(app, FAIL, "undeclared")
            self.assertEqual([f.bundle for f in result.findings if f.type == "undeclared"], ["App.app/" + place])
            self.app("App.app/" + place, STAT, FILES)
            self.assertEqual(self.check(app, PASS).programs_checked, 2 if place == "PlugIns/Widget.appex" else 3)

    def test_a_loose_library_or_helper_belongs_to_the_bundle_around_it(self):
        for place in ("Frameworks/libfoo.dylib", "App.debug.dylib", "helper"):
            shutil.rmtree(self.at("App.app"), ignore_errors=True)
            app = self.app("App.app", CLEAN, FILES)
            write(os.path.join(app, place), program(["_stat"], filetype=macho.MH_DYLIB))
            self.check(app, PASS)
            os.remove(os.path.join(app, "PrivacyInfo.xcprivacy"))
            result = self.check(app, FAIL, "undeclared")
            self.assertEqual(result.findings[0].programs, ["App.app/" + place])

    def test_a_framework_needs_its_own_manifest(self):
        app = self.app("Host.app", CLEAN, FILES)
        self.app("Host.app/Frameworks/Kit.framework", STAT)
        self.check(app, FAIL, "undeclared")

    def test_links_are_not_counted_twice(self):
        kit = self.at("Kit.framework")
        write(os.path.join(kit, "Versions/A/Kit"), program(["_stat"], platform="macOS"))
        write(os.path.join(kit, "Versions/A/Resources/PrivacyInfo.xcprivacy"), FILES)
        os.symlink("A", os.path.join(kit, "Versions/Current"))
        os.symlink("Versions/Current/Kit", os.path.join(kit, "Kit"))
        os.symlink("Versions/Current/Resources", os.path.join(kit, "Resources"))
        [report] = self.check(kit, NOT_COVERED).bundles
        self.assertEqual(([p.path for p in report.programs], report.manifest),
                         (["Kit.framework/Versions/A/Kit"], "Kit.framework/Versions/A/Resources/PrivacyInfo.xcprivacy"))

    def test_apples_swift_runtime_is_left_out_and_said(self):
        app = self.app()
        write(os.path.join(app, "Frameworks/libswiftFoundation.dylib"), program(["_NSURLCreationDateKey"], filetype=macho.MH_DYLIB))
        self.assertIn("apple-runtime", [f.type for f in self.check(app, PASS).findings])
        for name in ("libswiftyThing.dylib", "libswiftMyKit.dylib"):  # Apple's files are known by their full names
            write(os.path.join(app, "Frameworks", name), library(["_stat"]))
            self.check(app, FAIL, "undeclared")
            os.remove(os.path.join(app, "Frameworks", name))


class WhatCountsAsAUse(Apps):
    def found(self, data):
        app = self.app("Found.app", data)
        return {u.name: u.certainty for u in scan(app).bundles[0].programs[0].uses}

    def test_every_name_on_the_list_is_found_and_covered_by_its_category(self):
        for api in rules.APIS:
            data = {rules.FUNCTION: lambda n: program(["_" + n]), rules.CONSTANT: lambda n: program(["_" + n]),
                    rules.CLASS: lambda n: program(["_OBJC_CLASS_$_" + n]), rules.METHOD: lambda n: program(["_objc_msgSend"], calls=[n])}[api.kind](api.name)
            self.assertEqual(self.found(data), {api.name: "used"})
            for category in api.categories:
                app = self.app("Listed.app", data)
                self.check(app, FAIL, "undeclared")
                self.app("Listed.app", data, manifest(**{category: [sorted(rules.REASONS[category])[0]]}))
                self.check(app, PASS)
                os.remove(os.path.join(app, "PrivacyInfo.xcprivacy"))

    def test_app_storage_is_user_defaults(self):
        app = self.app("App.app", program([APP_STORAGE]))
        result = self.check(app, FAIL, "undeclared")
        self.assertEqual(result.findings[0].categories, [rules.DEFAULTS])
        self.check(self.app("App.app", program([APP_STORAGE]), manifest(UserDefaults=["CA92.1"])), PASS)

    def test_lookalikes_do_not_count(self):
        self.assertEqual(self.found(program(["_mystat", "_stat_thing", "_$s4stat"], ["stat", "statfs", "systemSize"], names=["systemSize"])), {})

    def test_an_apps_own_names_are_only_possible(self):
        for data in (program(["_objc_msgSend"], calls=["init"], names=["systemUptime"]),       # a field or property
                     program(["_puts"], ["systemUptime"]),                                    # text
                     program(["_objc_msgSend"], calls=["systemUptime"], defines=["systemUptime"])):  # its own method
            self.assertEqual(self.found(data), {"systemUptime": "possible"})
            app = self.app("Own.app", data)
            self.check(app, PASS, "possibly-undeclared")
            self.check(app, FAIL, "possibly-undeclared", strict=True)
        self.assertEqual(self.found(program([], ["NSUserDefaults"])), {"NSUserDefaults": "possible"})
        self.assertEqual(self.found(program(["_$s3Kit5setUpyySo14NSUserDefaultsCF"])), {"NSUserDefaults": "possible"})

    def test_a_method_call_that_cannot_be_told_apart_still_fails(self):
        data = program(["_objc_msgSend"], calls=["systemUptime"], pointers="broken")
        result = self.check(self.app("App.app", data), FAIL, "undeclared")
        self.assertIn("If this is a method of the app's own", self.message(result, "undeclared"))
        old = program(["_objc_msgSend"], calls=["systemUptime"], defines=["systemUptime"], relative_lists=False)
        self.check(self.app("App.app", old), FAIL, "undeclared")

    def test_an_own_method_does_not_hide_the_call_to_apples(self):
        for name, imports, calls in (("systemUptime", ["_OBJC_CLASS_$_NSProcessInfo"], []), ("activeInputModes", ["_OBJC_CLASS_$_UITextInputMode"], []),
                                     ("fileModificationDate", ["_OBJC_CLASS_$_UIDocument"], []), ("fileCreationDate", [], ["attributesOfItemAtPath:error:"])):
            wrapper = program(["_objc_msgSend"] + imports, calls=[name] + calls, defines=[name])
            self.assertEqual(self.found(wrapper), {name: "used"})
            result = self.check(self.app("App.app", wrapper), FAIL, "undeclared")
            self.assertIn("If this is a method of the app's own", self.message(result, "undeclared"))
            self.assertEqual(self.found(program(["_objc_msgSend"], calls=[name], defines=[name])), {name: "possible"})

    def test_a_method_of_the_apps_own_framework_is_only_possible(self):
        app = self.app("App.app", program(["_objc_msgSend"], calls=["systemUptime"]))
        self.check(app, FAIL, "undeclared")
        self.app("App.app/Frameworks/Kit.framework", library(defines=["systemUptime"]))
        self.check(app, PASS, "possibly-undeclared", "possibly-undeclared")
        self.app("App.app", program(["_objc_msgSend", "_OBJC_CLASS_$_NSProcessInfo"], calls=["systemUptime"]))
        self.check(app, FAIL, "possibly-undeclared", "undeclared")

    def test_a_stripped_program(self):
        for kind in (1, "bound"):
            self.check(self.app("App.app", program(["_OBJC_CLASS_$_NSUserDefaults"], stripped=kind)), FAIL, "undeclared")

    def test_a_sure_use_in_any_architecture_counts(self):
        self.assertEqual(self.found(universal(program([], ["NSUserDefaults"]), program(["_OBJC_CLASS_$_NSUserDefaults"]))), {"NSUserDefaults": "used"})

    def test_a_name_under_two_categories_is_one_problem(self):
        both = program(["_getattrlist"])
        result = self.check(self.app("App.app", both), FAIL, "undeclared")
        self.assertEqual(result.findings[0].categories, [rules.FILES, rules.DISK])
        for one in ("FileTimestamp", "DiskSpace"):
            self.check(self.app("App.app", both, manifest(**{one: ["C617.1" if one == "FileTimestamp" else "E174.1"]})), PASS)
        os.remove(self.at("App.app/PrivacyInfo.xcprivacy"))
        result = self.check(self.app("App.app", program(["_getattrlist", "_statfs"])), FAIL, "undeclared")
        self.assertEqual((result.findings[0].categories, result.findings[0].names), ([rules.DISK], ["getattrlist", "statfs"]))


    def test_a_declared_use_does_not_hide_a_possible_one(self):
        both = program(["_getattrlist"], ["NSFileSystemFreeSize"])
        self.check(self.app("App.app", both, FILES), FAIL, "possibly-undeclared", strict=True)
        os.remove(self.at("App.app/PrivacyInfo.xcprivacy"))
        self.check(self.app("App.app", program(["_statfs"], ["NSFileSystemFreeSize"])), FAIL, "undeclared")


class ThePlatform(Apps):
    def test_mac_programs_are_not_covered(self):
        for platform in ("macOS", "Mac Catalyst"):
            app = self.app("Mac.app", program(["_stat$INODE64", "_statfs"], platform=platform))
            result = self.check(app, NOT_COVERED)
            self.assertEqual([u.name for u in result.bundles[0].programs[0].uses], ["stat", "statfs"], "still listed")
            code, out, _ = self.run_main(app)
            self.assertEqual(code, 0)
            self.assertNotIn("PASS", out)

    def test_everything_in_a_mac_app(self):
        app = self.at("Mac.app")
        info = plistlib.dumps({"CFBundleExecutable": "Mac"})
        write(os.path.join(app, "Contents/Info.plist"), info)
        write(os.path.join(app, "Contents/MacOS/Mac"), program(["_stat"], platform="macOS"))
        write(os.path.join(app, "Contents/Resources/PrivacyInfo.xcprivacy"), manifest(FileTimestamp=[]))
        self.app("Mac.app/Contents/Library/SystemExtensions/Driver.dext", program(["_mach_absolute_time"], platform="DriverKit"))
        write(os.path.join(app, "Contents/Frameworks/libdamaged.dylib"), b"")
        result = self.check(app, NOT_COVERED)
        self.assertEqual((result.programs_checked, result.bundles[0].manifest), (0, "Mac.app/Contents/Resources/PrivacyInfo.xcprivacy"))
        write(os.path.join(app, "Contents/MacOS/Mac"), b"damaged")
        self.check(app, FAIL, "undeclared", "unreadable", "unreadable")
        phone = self.app("Phone.app", b"damaged")
        write(os.path.join(phone, "helper"), program(["_stat"], platform="macOS"))
        self.check(phone, UNCHECKED, "unreadable")

    def test_the_others_are(self):
        for platform in ("iOS", "iOS Simulator", "tvOS", "watchOS", "visionOS", None):
            self.check(self.app("App.app", program(["_stat"], platform=platform)), FAIL, "undeclared")

    def test_a_file_for_both_is_judged_by_its_iphone_part(self):
        both = universal(program(["_stat"], platform="macOS"), program(["_puts"], platform="iOS"))
        self.check(self.app("Kit.framework", both), PASS)


class TheManifest(Apps):
    def codes(self, **declared):
        return self.app("App.app", program(["_stat"]), manifest(**declared))

    def test_reason_codes(self):
        self.check(self.codes(FileTimestamp=["C617.1", "DDA9.1"]), PASS)
        self.check(self.codes(FileTimestamp=[]), FAIL, "no-reason")
        result = self.check(self.codes(FileTimestamp=["CA92.1", "C617.1"]), FAIL, "wrong-reason")
        self.assertIn("CA92.1 is a reason for UserDefaults", self.message(result, "wrong-reason"))
        self.check(self.codes(FileTimestamp=["to show dates"]), FAIL, "wrong-reason")

    def test_a_code_apple_may_have_added_is_a_warning_with_the_lists_date(self):
        result = self.check(self.codes(FileTimestamp=["C617.1", "9X9X.1"]), PASS, "unknown-reason")
        self.assertIn(rules.LIST_CHECKED, self.message(result, "unknown-reason"))
        result = self.check(self.codes(FileTimestamp=["C617.1", "C617.7"]), PASS, "unknown-reason")
        self.assertIn("did you mean C617.1?", self.message(result, "unknown-reason"))
        self.check(self.codes(FileTimestamp=["C617.1", "C617.7"]), FAIL, "unknown-reason", strict=True)

    def test_a_category_is_not_confirmed_by_an_unknown_code_alone(self):
        self.check(self.codes(FileTimestamp=["C617.7"]), UNCHECKED, "unknown-reason")
        self.check(self.codes(FileTimestamp=["C617.1\n"]), FAIL, "wrong-reason")

    def test_categories(self):
        self.check(self.codes(FileTimestamp=["C617.1"], NSPrivacyAccessedAPICategoryNew=["AAAA.1"]), PASS, "unknown-category")
        self.check(self.codes(FileTimestamp=["C617.1"], NSMadeUp=["AAAA.1"]), FAIL, "not-a-category")
        self.assertIn("not-seen", [f.type for f in self.check(self.codes(FileTimestamp=["C617.1"], DiskSpace=["E174.1"]), PASS).findings])

    def test_a_damaged_manifest(self):
        for bad in (b"garbage", plistlib.dumps([]), plistlib.dumps({"NSPrivacyAccessedAPITypes": "C617.1"}),
                    plistlib.dumps({"NSPrivacyAccessedAPITypes": ["C617.1"]}),
                    plistlib.dumps({"NSPrivacyAccessedAPITypes": [{"NSPrivacyAccessedAPIType": rules.FILES, "NSPrivacyAccessedAPITypeReasons": "C617.1"}]})):
            self.check(self.app("App.app", CLEAN, bad), FAIL, "manifest-unreadable")

    def test_a_failure_says_what_to_do(self):
        app = self.app("App.app", STAT)
        code, out, _ = self.run_main(app)
        self.assertEqual(code, 1)
        self.assertIn("App.app/PrivacyInfo.xcprivacy, which does not exist", out)
        self.assertIn("C617.1  files inside the app's own", out)

    def test_a_manifest_apple_may_not_count_is_pointed_out(self):
        for place in ("SDK_SDK.bundle", "Frameworks/Static.framework", "Resources", "Contents/Resources", "Versions/A/Resources"):
            shutil.rmtree(self.at("App.app"), ignore_errors=True)
            app = self.app("App.app", STAT)
            write(os.path.join(app, place, "PrivacyInfo.xcprivacy"), FILES)
            result = self.check(app, FAIL, "undeclared")
            self.assertIn("App.app/%s/PrivacyInfo.xcprivacy declares it (C617.1), but Apple may not count" % place, self.message(result, "undeclared"))


    def test_the_name_has_to_be_exact(self):
        app = self.app("App.app", STAT)
        write(os.path.join(app, "privacyinfo.xcprivacy"), FILES)
        self.assertIn("App.app/privacyinfo.xcprivacy declares it", self.message(self.check(app, FAIL, "undeclared"), "undeclared"))

    def test_a_resource_folder_called_like_a_mac_one_changes_nothing(self):
        app = self.app("App.app", STAT, FILES)
        for name in ("Versions/notes.txt", "Contents/notes.txt"):
            write(os.path.join(app, name), b"hello")
        self.check(app, PASS)


class TheOutput(Apps):
    def test_json(self):
        app = self.app("App.app", STAT, manifest(DiskSpace=[]))
        code, out, _ = self.run_main(app, "--json")
        result = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual((result["tool"], result["version"], result["format"], result["verdict"], result["programs_checked"], result["list_checked"]),
                         ("privacyscan", privacyscan.__version__, 1, "fail", 1, rules.LIST_CHECKED))
        self.assertEqual(result["bundles"][0]["declared"], {rules.DISK: []}, "nothing made up among Apple's categories")
        self.assertEqual({f["type"]: f["level"] for f in result["findings"]}, {"undeclared": "problem", "no-reason": "problem", "not-seen": "note"})
        self.assertEqual(result["bundles"][0]["programs"][0]["uses"][0],
                         {"name": "stat", "certainty": "used", "seen_as": "imported function", "categories": [rules.FILES], "listed_by": "apple"})

    def test_a_pass_says_how_much_was_checked_and_against_which_list(self):
        app = self.app("App.app", STAT, FILES)
        self.app("App.app/PlugIns/Widget.appex", CLEAN)
        code, out, _ = self.run_main(app)
        self.assertEqual(code, 0)
        self.assertIn("PASS: 2 programs checked", out)
        self.assertIn(rules.LIST_CHECKED, out)

    def test_our_own_names_are_marked(self):
        _, out, _ = self.run_main(self.app("App.app", program(["_stat64"])))
        self.assertIn("not on Apple's page by this name", out)

    def test_a_name_the_terminal_cannot_show(self):
        app = self.app("Caf\u00e9.app", CLEAN)
        for more in ([], ["--json"]):
            run = subprocess.run([sys.executable, "-m", "privacyscan", app] + more, capture_output=True, env=dict(os.environ, PYTHONIOENCODING="ascii"),
                                 cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            self.assertEqual((run.returncode, run.stderr), (0, b""))

    def test_strict(self):
        app = self.app("App.app", program(["_puts"], ["systemUptime"]))
        self.assertEqual(self.run_main(app)[0], 0)
        self.assertEqual(self.run_main(app, "--strict")[0], 1)


class TheList(unittest.TestCase):
    def test_it_agrees_with_itself(self):
        self.assertEqual(len({a.name for a in rules.APIS}), len(rules.APIS))
        self.assertEqual({c for a in rules.APIS for c in a.categories}, set(rules.CATEGORIES))
        codes = [code for reasons in rules.REASONS.values() for code in reasons]
        self.assertEqual((len(codes), len(set(codes))), (17, 17))
        self.assertTrue(all(re.match(r"^[0-9A-Z]{4}\.\d$", code) for code in codes))
        self.assertRegex(rules.LIST_CHECKED, r"^\d{4}-\d\d-\d\d$")

    def test_the_readme_lists_every_finding_type_and_the_version_is_in_the_changelog(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(here, "privacyscan", "scan.py"), encoding="utf-8") as f:
            source = f.read()
        types = set(re.findall(r'(?:add|Finding)\("([a-z-]+)"', source)) | {"undeclared", "possibly-undeclared"}
        with open(os.path.join(here, "README.md"), encoding="utf-8") as f:
            readme = f.read()
        self.assertEqual({t for t in types if "`%s`" % t not in readme}, set())
        with open(os.path.join(here, "CHANGELOG.md"), encoding="utf-8") as f:
            self.assertIn("## " + privacyscan.__version__, f.read())


if __name__ == "__main__":
    unittest.main()
