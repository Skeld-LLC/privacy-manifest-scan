# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""A small Mach-O reader: what a program imports, the Objective-C methods it calls and defines, and its plain text.

Reads thin and universal (fat) files, 32 and 64 bit, little endian (every Apple platform today). Standard library only,
so it runs on Linux CI as well as on a Mac. It never runs the program and never calls Apple's tools. Anything it cannot
read raises NotMachO: a file it only half understood must never look like a clean one.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple

MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
AR_MAGIC = b"!<arch>\n"
JAVA_FIRST_VERSION = 45  # a Java class file also starts with 0xCAFEBABE; its next number is never below this

MH_OBJECT = 0x1
MH_EXECUTE = 0x2
MH_DYLIB = 0x6
MH_BUNDLE = 0x8
MH_KEXT = 0xB
PROGRAM_TYPES = {MH_EXECUTE, MH_DYLIB, MH_BUNDLE, MH_KEXT}  # not object files, debug symbols or linker stubs

LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_SEGMENT_64 = 0x19
LC_ENCRYPTION_INFO = 0x21
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_ENCRYPTION_INFO_64 = 0x2C
LC_VERSION_MIN_TVOS = 0x2F
LC_VERSION_MIN_WATCHOS = 0x30
LC_BUILD_VERSION = 0x32
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_DYLD_CHAINED_FIXUPS = 0x80000034

PLATFORMS = {1: "macOS", 2: "iOS", 3: "tvOS", 4: "watchOS", 5: "bridgeOS", 6: "Mac Catalyst", 7: "iOS Simulator", 8: "tvOS Simulator",
             9: "watchOS Simulator", 10: "DriverKit", 11: "visionOS", 12: "visionOS Simulator"}
VERSION_MIN = {LC_VERSION_MIN_MACOSX: "macOS", LC_VERSION_MIN_IPHONEOS: "iOS", LC_VERSION_MIN_TVOS: "tvOS", LC_VERSION_MIN_WATCHOS: "watchOS"}

N_STAB = 0xE0
N_TYPE = 0x0E
N_EXT = 0x01
N_UNDF = 0x0

S_CSTRING_LITERALS = 0x2
RELATIVE_METHOD_LIST = 0x80000000


class NotMachO(ValueError):
    """The file is not a Mach-O program this reader can read in full."""


class StaticLibrary(NotMachO):
    """An archive of object files. It never runs by itself: its code is checked in the program it is linked into."""


@dataclass
class Slice:
    """One architecture's image."""

    cputype: int
    filetype: int = MH_EXECUTE
    platforms: Set[str] = field(default_factory=set)  # empty when the program does not say
    imports: Set[str] = field(default_factory=set)    # the names it needs from elsewhere, with the leading underscore
    texts: Set[str] = field(default_factory=set)      # whole plain C strings
    names: Set[str] = field(default_factory=set)      # everything in the Objective-C name section: methods, properties, fields
    called: Optional[Set[str]] = None                 # the methods it can call; None when that could not be worked out
    defined: Set[str] = field(default_factory=set)    # the methods its own classes and protocols define, where readable


@dataclass
class _Section:
    segment: str
    name: str
    addr: int
    data: bytes
    flags: int


def _cstr(raw: bytes) -> str:
    end = raw.find(b"\0")
    return (raw if end < 0 else raw[:end]).decode("utf-8", "replace")


def _part(data: bytes, start: int, size: int, what: str) -> bytes:
    if start < 0 or start + size > len(data):
        raise NotMachO("%s runs past the end of the file" % what)
    return data[start:start + size]


def _sections(data: bytes, base: int, off: int, is64: bool) -> Tuple[str, int, List[_Section]]:
    """The segment's name and address, and the sections this reader uses, from one segment load command."""
    segment = _cstr(data[off + 8 : off + 24])
    (vmaddr,) = struct.unpack_from("<Q" if is64 else "<I", data, off + 24)
    (nsects,) = struct.unpack_from("<I", data, off + (64 if is64 else 48))
    (cmdsize,) = struct.unpack_from("<I", data, off + 4)
    first, each = (72, 80) if is64 else (56, 68)
    if first + nsects * each > cmdsize:
        raise NotMachO("a segment lists more sections than it has room for")
    out = []
    for s in range(nsects):
        p = off + first + s * each
        name, owner = _cstr(data[p : p + 16]), _cstr(data[p + 16 : p + 32])
        if is64:
            addr, size, fileoff, _, _, _, flags = struct.unpack_from("<QQIIIII", data, p + 32)
        else:
            addr, size, fileoff, _, _, _, flags = struct.unpack_from("<IIIIIII", data, p + 32)
        if name in ("__cstring", "__objc_methname", "__objc_selrefs", "__objc_methlist") or flags & 0xFF == S_CSTRING_LITERALS:
            out.append(_Section(owner, name, addr, _part(data, base + fileoff, size, "section %s" % name), flags))
    return segment, vmaddr, out


def _symbol_imports(data: bytes, base: int, off: int, is64: bool) -> Set[str]:
    """The undefined names in the symbol table. A stripped program may have lost some, so this is never the only source."""
    symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", data, off + 8)
    entry = struct.Struct("<IBBHQ" if is64 else "<IBBHI")
    symbols = _part(data, base + symoff, nsyms * entry.size, "the symbol table")
    names = _part(data, base + stroff, strsize, "the symbol name table")
    out = set()
    for n_strx, n_type, _, _, _ in entry.iter_unpack(symbols):
        if n_type & N_STAB or n_type & N_TYPE != N_UNDF or not n_type & N_EXT or n_strx == 0:
            continue
        out.add(_name_at(names, n_strx))
    return out


def _chained_imports(data: bytes, base: int, off: int) -> Set[str]:
    """The names dyld itself looks up when the program starts, in the format Apple's linker writes for iOS 14 and later."""
    start, size = struct.unpack_from("<II", data, off + 8)
    if not size:
        return set()
    blob = _part(data, base + start, size, "the import table")
    _, _, imports_at, names_at, count, kind, packed = struct.unpack_from("<IIIIIII", blob, 0)
    entry = {1: 4, 2: 8, 3: 16}.get(kind)
    if entry is None or packed not in (0, 1):
        raise NotMachO("its import table is in a format this reader does not know")
    names = zlib.decompress(blob[names_at:]) if packed else blob[names_at:]
    out = set()
    for i in range(count):
        at = imports_at + i * entry
        name = struct.unpack_from("<Q", blob, at)[0] >> 32 if kind == 3 else struct.unpack_from("<I", blob, at)[0] >> 9
        out.add(_name_at(names, name))
    return out


def _bound_imports(data: bytes, base: int, off: int) -> Set[str]:
    """The same for older programs: small instructions for dyld, with the names among them."""
    numbers = struct.unpack_from("<IIIIIIII", data, off + 8)
    out: Set[str] = set()
    for start, size in (numbers[2:4], numbers[4:6], numbers[6:8]):  # ordinary, weak and lazy
        code = _part(data, base + start, size, "the import instructions")
        i = 0
        while i < len(code):
            instruction, low = code[i] & 0xF0, code[i] & 0x0F
            i += 1
            if instruction == 0x40:  # a name follows
                name = _name_at(code, i)
                i = code.index(b"\0", i) + 1
                if not low & 0x8:  # otherwise the program's own definition
                    out.add(name)
            else:
                following = {0x20: 1, 0x60: 1, 0x70: 1, 0x80: 1, 0xA0: 1, 0xC0: 2, 0xD0: 0 if low else 1}.get(instruction, 0)
                if instruction > 0xD0:
                    raise NotMachO("its import instructions are in a format this reader does not know")
                for _ in range(following):  # numbers of any length: the top bit says another byte follows
                    while code[i] & 0x80:
                        i += 1
                    i += 1
    return out


def _name_at(names: bytes, start: int) -> str:
    end = names.find(b"\0", start)
    if start >= len(names) or end < 0:
        raise NotMachO("the name of something it imports is outside the name table")
    return names[start:end].decode("utf-8", "replace")


class _Strings:
    """Looks up the text at an address, only where a string starts."""

    def __init__(self, sections: List[_Section]):
        self.sections = [s for s in sections if s.name == "__objc_methname" or s.flags & 0xFF == S_CSTRING_LITERALS]

    def at(self, addr: int) -> Optional[str]:
        for s in self.sections:
            i = addr - s.addr
            if 0 <= i < len(s.data) and (i == 0 or s.data[i - 1] == 0):
                end = s.data.find(b"\0", i)
                return s.data[i : end if end >= 0 else len(s.data)].decode("utf-8", "replace")
        return None


def _pointer_readings(base_addr: int, is64: bool) -> List[Callable[[int], int]]:
    """The ways a pointer on disk can be written: plain, or packed into dyld's chained fixups as an address or an offset."""
    masks = (0xFFFFFFFFF, 0x7FFFFFFFFFF) if is64 else (0x3FFFFFF,)
    readings: List[Callable[[int], int]] = [lambda raw: raw]
    for mask in masks:
        readings.append(lambda raw, m=mask: raw & m)
        readings.append(lambda raw, m=mask: base_addr + (raw & m))
    return readings


def _method_references(sections: List[_Section], base_addr: int, is64: bool) -> Optional[Dict[int, str]]:
    """Address of each method reference -> the method's name. None when the pointers could not be read.

    A program calls an Objective-C method through one of these. The right reading of the pointers is the one under which
    every one of them lands on the start of a string, so a wrong guess cannot pass."""
    strings = _Strings(sections)
    size = 8 if is64 else 4
    out: Dict[int, str] = {}
    for s in (s for s in sections if s.name == "__objc_selrefs"):
        raw = [struct.unpack_from("<Q" if is64 else "<I", s.data, i)[0] for i in range(0, len(s.data) - size + 1, size)]
        for reading in _pointer_readings(base_addr, is64):
            found: Dict[int, str] = {}
            for i, value in enumerate(raw):
                name = strings.at(reading(value))
                if name is None:
                    break
                found[s.addr + i * size] = name
            else:
                out.update(found)
                break
        else:
            return None
    return out


def _defined_methods(sections: List[_Section], references: Dict[int, str]) -> Set[str]:
    """The methods in the program's own method lists (the relative kind, which Apple's linker writes for iOS 14 and later).

    Stops at the first thing it does not recognize: a method it misses is only reported more firmly than it needs to be."""
    strings = _Strings(sections)
    out: Set[str] = set()
    for s in (s for s in sections if s.name == "__objc_methlist"):
        o = 0
        while o + 8 <= len(s.data):
            flags, count = struct.unpack_from("<II", s.data, o)
            if flags == 0:  # padding between lists
                o += 4
                continue
            if not flags & RELATIVE_METHOD_LIST or flags & 0xFFFC != 12 or o + 8 + count * 12 > len(s.data):
                break
            for i in range(count):
                at = o + 8 + i * 12
                target = s.addr + at + struct.unpack_from("<i", s.data, at)[0]
                name = references.get(target) or strings.at(target)
                if name:
                    out.add(name)
            o += 8 + count * 12
    return out


def _read_slice(data: bytes, base: int) -> Slice:
    if data[base : base + len(AR_MAGIC)] == AR_MAGIC:
        raise StaticLibrary("it is a static library, which is checked as part of the app it is linked into")
    (magic,) = struct.unpack_from("<I", data, base)
    if magic not in (MH_MAGIC, MH_MAGIC_64):
        raise NotMachO("not a little-endian Mach-O image (magic %#x)" % magic)
    is64 = magic == MH_MAGIC_64
    _, cputype, _, filetype, ncmds, sizeofcmds, _ = struct.unpack_from("<IiiIIII", data, base)
    out = Slice(cputype=cputype, filetype=filetype)
    if filetype not in PROGRAM_TYPES:
        return out
    off = base + (32 if is64 else 28)
    end_cmds = off + sizeofcmds
    if end_cmds > len(data):
        raise NotMachO("load commands run past the end of the file")
    sections: List[_Section] = []
    text_addr = 0
    has_imports = False
    for _ in range(ncmds):
        if off + 8 > end_cmds:
            raise NotMachO("the load command list is cut short")
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize < 8 or off + cmdsize > end_cmds:
            raise NotMachO("a load command has a bad size")
        if cmd == LC_SYMTAB:
            out.imports |= _symbol_imports(data, base, off, is64)
            has_imports = True
        elif cmd == LC_DYLD_CHAINED_FIXUPS:
            out.imports |= _chained_imports(data, base, off)
            has_imports = True
        elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            out.imports |= _bound_imports(data, base, off)
            has_imports = True
        elif cmd == (LC_SEGMENT_64 if is64 else LC_SEGMENT):
            segment, vmaddr, found = _sections(data, base, off, is64)
            sections += found
            if segment == "__TEXT":
                text_addr = vmaddr
        elif cmd == LC_BUILD_VERSION:
            (platform,) = struct.unpack_from("<I", data, off + 8)
            out.platforms.add(PLATFORMS.get(platform, "platform %d" % platform))
        elif cmd in VERSION_MIN:
            out.platforms.add(VERSION_MIN[cmd])
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and struct.unpack_from("<I", data, off + 16)[0]:
            raise NotMachO("it is encrypted, as apps downloaded from the App Store are; check the build before it is uploaded")
        off += cmdsize
    if not has_imports:
        raise NotMachO("it has no table of the names it imports")
    for s in sections:
        if s.name in ("__cstring", "__objc_methname"):
            target = out.names if s.name == "__objc_methname" else out.texts
            target |= {piece.decode("utf-8", "replace") for piece in s.data.split(b"\0") if piece}
    references = _method_references(sections, text_addr, is64)
    if references is not None:
        out.defined = _defined_methods(sections, references)
        if any(s.name == "__objc_selrefs" for s in sections) or not any(name.startswith("_objc_msgSend") for name in out.imports):
            out.called = set(references.values())
    return out


def read(path: str) -> List[Slice]:
    """Every architecture slice in the file at `path`. Raises NotMachO for anything it cannot read in full."""
    with open(path, "rb") as f:
        data = f.read()
    try:
        (be_magic,) = struct.unpack_from(">I", data, 0)
        if be_magic not in (FAT_MAGIC, FAT_MAGIC_64):
            return [_read_slice(data, 0)]
        (narch,) = struct.unpack_from(">I", data, 4)
        if not 0 < narch < JAVA_FIRST_VERSION:
            raise NotMachO("not a universal file")
        slices = []
        for i in range(narch):
            if be_magic == FAT_MAGIC:
                _, _, offset, _, _ = struct.unpack_from(">iiIII", data, 8 + i * 20)
            else:
                _, _, offset, _, _, _ = struct.unpack_from(">iiQQII", data, 8 + i * 32)
            slices.append(_read_slice(data, offset))
        return slices
    except (struct.error, OverflowError, IndexError, zlib.error):
        raise NotMachO("it is cut short or damaged") from None


def may_run(path: str) -> bool:
    """False when the file is no Mach-O program at all, or holds only what never runs by itself: object files, debug
    symbols, static libraries. True for a damaged program, so that reading it says what is wrong. Raises OSError when it
    cannot be opened."""
    with open(path, "rb") as f:
        head = f.read(16)
        if len(head) < 4:
            return False
        (big,) = struct.unpack(">I", head[:4])
        if big not in (FAT_MAGIC, FAT_MAGIC_64):
            return _thin_may_run(head)
        if len(head) < 8:
            return True
        (narch,) = struct.unpack(">I", head[4:8])
        if narch >= JAVA_FIRST_VERSION:
            return False
        entry = struct.Struct(">iiIII" if big == FAT_MAGIC else ">iiQQII")
        f.seek(8)
        table = f.read(entry.size * narch)
        if narch == 0 or len(table) < entry.size * narch:
            return True
        for one in entry.iter_unpack(table):
            try:
                f.seek(one[2])
            except (OverflowError, ValueError, OSError):  # an offset no file can have
                return True
            head = f.read(16)
            if len(head) < 16 or (head[:8] != AR_MAGIC and (_thin_may_run(head) or not _is_macho(head))):
                return True
        return False


def _is_macho(head: bytes) -> bool:
    return struct.unpack("<I", head[:4])[0] in (MH_MAGIC, MH_MAGIC_64)


def _thin_may_run(head: bytes) -> bool:
    return _is_macho(head) and (len(head) < 16 or struct.unpack("<I", head[12:16])[0] in PROGRAM_TYPES)
