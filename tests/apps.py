# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Builds small made-up programs and apps byte by byte, so every rule can be tested on any computer, with no compiler.

The names used are the ones Apple's compilers really write; test_compiled.py checks that on a Mac."""

import os
import plistlib
import struct
import zlib

from privacyscan import macho
from privacyscan.rules import PREFIX

TEXT = "__TEXT"
DATA = "__DATA"
PLATFORM = {name: number for number, name in macho.PLATFORMS.items()}

# As imported by a SwiftUI app compiled with Xcode 26.3 whose only storage is `@AppStorage("name") private var name = ""`.
APP_STORAGE = "_$s7SwiftUI10AppStorageV12wrappedValue_5storeACySSGSS_SSSo14NSUserDefaultsCSgtcSSRszlufC"


def _packed(kind, addr, base):
    """A pointer to `addr` the way a linker may write it to disk."""
    marks = 0x5 << 52  # the "next" field, which has to be ignored
    return {"plain": addr, "address": addr | marks, "offset": (addr - base) | marks, "arm64e": (addr - base) | (0x5 << 51),
            "32": (addr & 0x3FFFFFF) | (0x5 << 26), "broken": 0x7}[kind]


def _chained(imports, kind, packed):
    """The table of imported names that Apple's linker writes for dyld, for iOS 14 and later."""
    names, entries = b"\0", b""
    for name in imports:
        entries += {1: struct.pack("<I", 1 | len(names) << 9), 2: struct.pack("<Ii", 1 | len(names) << 9, 0),
                    3: struct.pack("<QQ", 1 | len(names) << 32, 0)}[kind]
        names += name.encode() + b"\0"
    return struct.pack("<IIIIIII", 0, 0, 28, 28 + len(entries), len(imports), kind, packed) + entries + (zlib.compress(names) if packed else names)


def _bound(imports):
    """The same for older systems, with every kind of instruction in it."""
    out = b"\x11\x51\x72\x80\x01"                                       # library 1, pointers, segment 2 at 0x80
    for name in imports:
        out += b"\x40" + name.encode() + b"\0\x90"                        # a name, and one place for it
    return (out + b"\x20\x81\x01\x60\x7f\x80\x88\x01\xa0\x08\xb2\xc0\x02\x88\x01"  # numbers of one and two bytes
            + b"\x48_mine\0\x90\xd0\x05\xd1\x3f\0")                       # one it defines itself, and the arm64e instructions


def program(imports=(), texts=(), calls=(), defines=(), names=(), platform="iOS", bits=64, pointers="offset", filetype=macho.MH_EXECUTE,
            encrypted=False, symbols=True, spare_names=0, relative_lists=True, selrefs=True, stripped=None):
    """One architecture. `calls` are methods it calls, `defines` are methods of its own, `names` are only names (fields, properties).

    `stripped` takes the imports out of the symbol table. They are then only where dyld looks: in a chained table of format
    1, 2, 3 or "packed", or among "bound", "weak" or "lazy" instructions."""
    is64 = bits == 64
    if not is64 and pointers == "offset":
        pointers = "32"
    base = 0x100000000 if is64 else 0x4000
    word = 8 if is64 else 4
    methods = list(dict.fromkeys(list(calls) + list(defines)))
    header_size, segment_size, section_size = (32, 72, 80) if is64 else (28, 56, 68)
    has_refs = selrefs and bool(methods)
    text_sections = ["__cstring", "__objc_methname"] + (["__objc_methlist"] if defines and relative_lists else [])
    commands_size = segment_size * 2 + section_size * (len(text_sections) + has_refs)
    in_instructions = stripped in ("bound", "weak", "lazy")
    commands_size += (24 if platform else 0) + (24 if symbols else 0) + (24 if encrypted else 0) + (48 if in_instructions else 16 if stripped else 0)
    at = header_size + commands_size
    at += -at % 8

    def blob(strings):
        out, offsets = b"", {}
        for s in strings:
            offsets[s] = len(out)
            out += s.encode() + b"\0"
        return out, offsets

    cstring, _ = blob(texts)
    methname, where = blob(dict.fromkeys(methods + list(names)))
    cstring_at = at
    methname_at = cstring_at + len(cstring)
    refs_at = methname_at + len(methname)
    refs_at += -refs_at % 8
    refs = b"".join(struct.pack("<Q" if is64 else "<I", _packed(pointers, base + methname_at + where[m], base)) for m in methods) if has_refs else b""
    lists_at = refs_at + len(refs)
    lists_at += -lists_at % 8
    lists = b""
    if "__objc_methlist" in text_sections:
        for m in defines:  # one list each, as separate classes would have
            entry_at = lists_at + len(lists) + 8
            lists += struct.pack("<IIiii", macho.RELATIVE_METHOD_LIST | 12, 1, refs_at + methods.index(m) * word - entry_at, 0, 0)
            lists += b"\0" * (-len(lists) % 8)
    symbols_at = lists_at + len(lists)
    symbols_at += -symbols_at % 8
    table, name_table = b"", b"\0"
    for name in () if stripped else imports:
        table += struct.pack("<IBBHQ" if is64 else "<IBBHI", len(name_table), macho.N_EXT | macho.N_UNDF, 0, 0, 0)
        name_table += name.encode() + b"\0"
    name_table += b"x" * spare_names + b"\0"
    for_dyld_at = symbols_at + len(table) + len(name_table)
    for_dyld = _bound(imports) if in_instructions else _chained(imports, 1 if stripped == "packed" else stripped, stripped == "packed") if stripped else b""

    def section(name, segment, start, data, flags):
        return struct.pack("<16s16sQQIIIIIIII" if is64 else "<16s16sIIIIIIIII", name.encode(), segment.encode(), base + start, len(data), start, 0, 0, 0, flags,
                           *((0, 0, 0) if is64 else (0, 0)))

    def segment(name, sections):
        size = segment_size + section_size * len(sections)
        return struct.pack("<II16sQQQQiiII" if is64 else "<II16sIIIIiiII", macho.LC_SEGMENT_64 if is64 else macho.LC_SEGMENT, size, name.encode(),
                           base if name == TEXT else base + refs_at, 0, 0, 0, 5, 5, len(sections), 0) + b"".join(sections)

    parts = {"__cstring": (cstring_at, cstring, 2), "__objc_methname": (methname_at, methname, 2), "__objc_methlist": (lists_at, lists, 0)}
    commands = segment(TEXT, [section(n, TEXT, *parts[n]) for n in text_sections])
    commands += segment(DATA, [section("__objc_selrefs", DATA, refs_at, refs, 0)] if has_refs else [])
    count = 2
    if platform:
        commands += struct.pack("<IIIIII", macho.LC_BUILD_VERSION, 24, PLATFORM[platform], 0, 0, 0)
        count += 1
    if encrypted:
        commands += struct.pack("<IIIIII", macho.LC_ENCRYPTION_INFO_64, 24, 0, 0, 1, 0)
        count += 1
    if symbols:
        commands += struct.pack("<IIIIII", macho.LC_SYMTAB, 24, symbols_at, 0 if stripped else len(imports), symbols_at + len(table), len(name_table))
        count += 1
    if in_instructions:
        at = {"bound": 2, "weak": 4, "lazy": 6}[stripped]
        numbers = [0] * 10
        numbers[at:at + 2] = for_dyld_at, len(for_dyld)
        commands += struct.pack("<II10I", macho.LC_DYLD_INFO_ONLY, 48, *numbers)
        count += 1
    elif stripped:
        commands += struct.pack("<IIII", macho.LC_DYLD_CHAINED_FIXUPS, 16, for_dyld_at, len(for_dyld))
        count += 1
    header = struct.pack("<IiiIIII", macho.MH_MAGIC_64 if is64 else macho.MH_MAGIC, 0x0100000C if is64 else 12, 0, filetype, count, len(commands), 0)
    out = header + (b"\0" * 4 if is64 else b"") + commands
    for start, data in ((cstring_at, cstring), (methname_at, methname), (refs_at, refs), (lists_at, lists), (symbols_at, table + name_table), (for_dyld_at, for_dyld)):
        out += b"\0" * (start - len(out)) + data
    return out


def universal(*slices, wide=False):
    """A universal (fat) file around the given programs."""
    entry = 32 if wide else 20
    out = struct.pack(">II", macho.FAT_MAGIC_64 if wide else macho.FAT_MAGIC, len(slices))
    at, table, body = 4096, b"", b""
    for data in slices:
        table += struct.pack(">iiQQII", 0, 0, at, len(data), 12, 0) if wide else struct.pack(">iiIII", 0, 0, at, len(data), 12)
        padded = data + b"\0" * (-len(data) % 4096)
        body += padded
        at += len(padded)
    assert len(table) == entry * len(slices)
    out += table
    return out + b"\0" * (4096 - len(out)) + body


def manifest(**declared):
    """manifest(FileTimestamp=["C617.1"]) -> the bytes of a PrivacyInfo.xcprivacy."""
    return plistlib.dumps({"NSPrivacyTracking": False, "NSPrivacyAccessedAPITypes": [
        {"NSPrivacyAccessedAPIType": c if c.startswith("NS") or "." in c else PREFIX + c, "NSPrivacyAccessedAPITypeReasons": codes}
        for c, codes in declared.items()]})


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    return path


def bundle(path, data=None, privacy=None, name=None, info=True):
    """An iPhone-style bundle folder with an Info.plist, a program and a manifest, each only when given."""
    os.makedirs(path, exist_ok=True)
    name = name or os.path.splitext(os.path.basename(path))[0]
    if info:
        write(os.path.join(path, "Info.plist"), plistlib.dumps({"CFBundleExecutable": name}))
    if data is not None:
        write(os.path.join(path, name), data)
    if privacy is not None:
        write(os.path.join(path, "PrivacyInfo.xcprivacy"), privacy)
    return path
