# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""The Mach-O reader against hand-built bytes, so it is tested on any computer (no compiler needed)."""

import os
import struct
import tempfile
import time
import unittest

from privacyscan import macho
from tests.apps import program, universal


class Files(unittest.TestCase):
    def write(self, data):
        f = tempfile.NamedTemporaryFile(delete=False)
        f.write(data)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def read(self, data):
        return macho.read(self.write(data))

    def unreadable(self, data, words):
        with self.assertRaises(macho.NotMachO) as caught:
            self.read(data)
        self.assertIn(words, str(caught.exception))


class ReaderTests(Files):
    def test_thin(self):
        [s] = self.read(program(["_stat", "_OBJC_CLASS_$_NSUserDefaults"], ["systemUptime", "hello"]))
        self.assertEqual(s.imports, {"_stat", "_OBJC_CLASS_$_NSUserDefaults"})
        self.assertEqual(s.texts, {"systemUptime", "hello"})
        self.assertEqual(s.platforms, {"iOS"})

    def test_32_bit(self):
        [s] = self.read(program(["_stat"], ["hello"], calls=["systemUptime"], defines=["mine"], platform="watchOS", bits=32))
        self.assertEqual((s.imports, s.texts, s.platforms), ({"_stat"}, {"hello"}, {"watchOS"}))
        self.assertEqual((s.called, s.defined), ({"systemUptime", "mine"}, {"mine"}))

    def test_universal_both_kinds(self):
        for wide in (False, True):
            slices = self.read(universal(program(["_statfs"]), program(["_lstat"], bits=32), wide=wide))
            self.assertEqual([s.imports for s in slices], [{"_statfs"}, {"_lstat"}])

    def test_a_stripped_program_still_tells_what_it_imports(self):
        names = {"_stat", "_OBJC_CLASS_$_NSUserDefaults"}
        for bits in (64, 32):
            for kind in (1, 2, 3, "packed", "bound", "weak", "lazy"):
                for symbols in (True, False):
                    [s] = self.read(program(sorted(names), ["hello"], bits=bits, stripped=kind, symbols=symbols))
                    self.assertEqual((s.imports, s.texts), (names, {"hello"}), kind)

    def test_older_way_of_naming_the_platform(self):
        data = program(["_stat"], platform="iOS")
        old = data.replace(struct.pack("<II", macho.LC_BUILD_VERSION, 24), struct.pack("<II", macho.LC_VERSION_MIN_IPHONEOS, 24))
        self.assertEqual(self.read(old)[0].platforms, {"iOS"})

    def test_method_calls_are_told_from_names_however_the_pointers_are_written(self):
        for pointers in ("plain", "address", "offset", "arm64e"):
            [s] = self.read(program(["_objc_msgSend"], calls=["systemUptime"], defines=["mine", "other"], names=["aField"], pointers=pointers))
            self.assertEqual(s.called, {"systemUptime", "mine", "other"}, pointers)
            self.assertEqual(s.defined, {"mine", "other"}, pointers)
            self.assertEqual(s.names, {"systemUptime", "mine", "other", "aField"}, pointers)

    def test_pointers_that_cannot_be_read_are_not_guessed(self):
        [s] = self.read(program(["_objc_msgSend"], calls=["systemUptime"], pointers="broken"))
        self.assertIsNone(s.called)

    def test_no_references_means_no_calls_only_without_objc_msgsend(self):
        self.assertEqual(self.read(program(names=["systemUptime"]))[0].called, set())
        self.assertIsNone(self.read(program(["_objc_msgSend"], names=["systemUptime"]))[0].called)

    def test_large_name_table_is_quick(self):
        data = program(["_sym%05d" % i for i in range(4000)], spare_names=40 << 20)
        path = self.write(data)
        start = time.time()
        self.assertEqual(len(macho.read(path)[0].imports), 4000)
        self.assertLess(time.time() - start, 5)  # 0.2.0 needed a minute and a half


class DamagedTests(Files):
    def test_what_is_not_a_program(self):
        library = b"!<arch>\n" + b"x" * 60
        for what, data in {"a script": b"#!/bin/sh\n", "empty": b"", "a Java class file": b"\xca\xfe\xba\xbe\x00\x00\x00\x41" + b"java" * 9,
                           "an object file": program(filetype=macho.MH_OBJECT), "debug symbols": universal(program(filetype=0xA)),
                           "a static library": library, "a universal one": universal(library, library, wide=True)}.items():
            self.assertFalse(macho.may_run(self.write(data)), what)
        self.unreadable(b"#!/bin/sh\necho hi\n", "not a little-endian")
        self.unreadable(b"!<arch>\n" + b"x" * 60, "static library")

    def test_a_damaged_program_still_counts_as_one(self):
        whole, both = program(["_stat"]), universal(program(["_stat"]), program(["_stat"]), wide=True)
        for data in (whole, whole[:10], whole[:200], both, both[:6], both[:20], both[:4100], struct.pack(">II", macho.FAT_MAGIC, 0)):
            self.assertTrue(macho.may_run(self.write(data)))
        for offset in (2 ** 62, 2 ** 63 - 1, 2 ** 64 - 1):  # further than any file goes
            data = both[:16] + struct.pack(">Q", offset) + both[24:]
            self.assertTrue(macho.may_run(self.write(data)))
            self.unreadable(data, "cut short")

    def test_every_way_of_cutting_a_program_short_is_an_answer_not_a_crash(self):
        programs = [program(["_stat"], ["hello"], calls=["systemUptime"], defines=["mine"]), universal(program(["_stat"]))[:4500]]
        for data in programs + [program(["_stat"], stripped=kind) for kind in (1, "packed", "lazy")]:
            for size in range(len(data)):
                with self.assertRaises(macho.NotMachO, msg=size):
                    self.read(data[:size])

    def test_header_and_commands(self):
        self.unreadable(struct.pack(">II", macho.FAT_MAGIC, 3), "cut short")
        short = struct.pack("<IiiIIIII", macho.MH_MAGIC_64, 0, 0, macho.MH_EXECUTE, 1, 8, 0, 0)
        self.unreadable(short + struct.pack("<II", macho.LC_SEGMENT_64, 8), "cut short")
        self.unreadable(short + struct.pack("<II", macho.LC_SEGMENT_64, 4), "bad size")
        sections = bytearray(program(["_stat"]))
        struct.pack_into("<I", sections, 32 + 64, 5000)
        self.unreadable(bytes(sections), "more sections")

    def test_what_cannot_be_seen_is_said(self):
        self.unreadable(program(["_stat"], encrypted=True), "encrypted")
        self.unreadable(program(symbols=False), "no table of the names")
        chained = program(["_stat"], stripped=1)
        at = chained.index(struct.pack("<IIIII", 0, 0, 28, 32, 1)) + 20
        self.unreadable(chained[:at] + struct.pack("<I", 9) + chained[at + 4:], "does not know")
        self.unreadable(program(["_stat"], stripped="lazy").replace(b"\xd0\x05", b"\xe0\x05"), "does not know")

    def test_files_that_never_run_are_not_read(self):
        [s] = self.read(program(["_stat"], filetype=0xA))  # debug symbols
        self.assertNotIn(s.filetype, macho.PROGRAM_TYPES)
        self.assertEqual(s.imports, set())


if __name__ == "__main__":
    unittest.main()
