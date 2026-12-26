# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Apple's required reason APIs, in one list: each name, its categories, how it shows up in a program, and whose name it is.

This is the only place names and reason codes are kept. From Apple's NSPrivacyAccessedAPIType and
NSPrivacyAccessedAPITypeReasons pages, last compared on LIST_CHECKED. To update: compare both pages, change this file,
change the date.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Tuple

LIST_CHECKED = "2026-12-22"

PREFIX = "NSPrivacyAccessedAPICategory"
FILES = PREFIX + "FileTimestamp"
BOOT = PREFIX + "SystemBootTime"
DISK = PREFIX + "DiskSpace"
KEYBOARDS = PREFIX + "ActiveKeyboards"
DEFAULTS = PREFIX + "UserDefaults"

# How a name shows up in a compiled program.
FUNCTION = "function"  # an imported C function: _stat
CONSTANT = "constant"  # an imported Objective-C constant: _NSFileModificationDate
CLASS = "class"        # an imported Objective-C class, also inside the names of SwiftUI's own functions
METHOD = "method"      # an Objective-C method the program calls: systemUptime

APPLE = "apple"        # on Apple's page
SKELD = "skeld"        # not on Apple's page: our addition, another name for something that is


@dataclass(frozen=True)
class API:
    name: str                    # as it is spelled in a program, without the leading underscore
    kind: str
    categories: Tuple[str, ...]  # more than one: declaring any of them covers it
    listed_by: str = APPLE
    apple_name: str = ""         # Apple's Swift spelling, where it differs
    through: str = ""            # an imported Swift name that starts like this uses it too
    reached_by: Tuple[str, ...] = ()  # for a method: Apple's classes that have it, and methods that lead to it


# The methods that give the dictionary fileModificationDate and fileCreationDate are asked of.
FILE_ATTRIBUTES = ("attributesOfItemAtPath:error:", "fileAttributes", "directoryAttributes", "fileAttributesAtPath:traverseLink:")

APIS: Tuple[API, ...] = (
    # Apple: AppStorage is "a property wrapper type that reflects a value from UserDefaults".
    API("NSUserDefaults", CLASS, (DEFAULTS,), apple_name="UserDefaults", through="$s7SwiftUI10AppStorageV"),

    API("NSFileCreationDate", CONSTANT, (FILES,), apple_name="FileAttributeKey.creationDate"),
    API("NSFileModificationDate", CONSTANT, (FILES,), apple_name="FileAttributeKey.modificationDate"),
    API("NSURLContentModificationDateKey", CONSTANT, (FILES,), apple_name="URLResourceKey.contentModificationDateKey"),
    API("NSURLCreationDateKey", CONSTANT, (FILES,), apple_name="URLResourceKey.creationDateKey"),
    API("fileModificationDate", METHOD, (FILES,), apple_name="UIDocument.fileModificationDate",
        reached_by=("UIDocument",) + FILE_ATTRIBUTES),
    API("fileCreationDate", METHOD, (FILES,), SKELD, reached_by=FILE_ATTRIBUTES),  # NSDictionary's shortcut to NSFileCreationDate
    API("getattrlistbulk", FUNCTION, (FILES,)),
    API("stat", FUNCTION, (FILES,)),
    API("fstat", FUNCTION, (FILES,)),
    API("fstatat", FUNCTION, (FILES,)),
    API("lstat", FUNCTION, (FILES,)),
    API("stat64", FUNCTION, (FILES,), SKELD),          # older names of the same functions
    API("fstat64", FUNCTION, (FILES,), SKELD),
    API("lstat64", FUNCTION, (FILES,), SKELD),

    API("getattrlist", FUNCTION, (FILES, DISK)),
    API("fgetattrlist", FUNCTION, (FILES, DISK)),
    API("getattrlistat", FUNCTION, (FILES, DISK)),

    API("systemUptime", METHOD, (BOOT,), apple_name="ProcessInfo.systemUptime", reached_by=("NSProcessInfo",)),
    API("mach_absolute_time", FUNCTION, (BOOT,)),

    API("NSURLVolumeAvailableCapacityKey", CONSTANT, (DISK,), apple_name="URLResourceKey.volumeAvailableCapacityKey"),
    API("NSURLVolumeAvailableCapacityForImportantUsageKey", CONSTANT, (DISK,),
        apple_name="URLResourceKey.volumeAvailableCapacityForImportantUsageKey"),
    API("NSURLVolumeAvailableCapacityForOpportunisticUsageKey", CONSTANT, (DISK,),
        apple_name="URLResourceKey.volumeAvailableCapacityForOpportunisticUsageKey"),
    API("NSURLVolumeTotalCapacityKey", CONSTANT, (DISK,), apple_name="URLResourceKey.volumeTotalCapacityKey"),
    API("NSFileSystemFreeSize", CONSTANT, (DISK,), apple_name="FileAttributeKey.systemFreeSize"),
    API("NSFileSystemSize", CONSTANT, (DISK,), apple_name="FileAttributeKey.systemSize"),
    API("statfs", FUNCTION, (DISK,)),
    API("statvfs", FUNCTION, (DISK,)),
    API("fstatfs", FUNCTION, (DISK,)),
    API("fstatvfs", FUNCTION, (DISK,)),
    API("statfs64", FUNCTION, (DISK,), SKELD),
    API("fstatfs64", FUNCTION, (DISK,), SKELD),

    API("activeInputModes", METHOD, (KEYBOARDS,), apple_name="UITextInputMode.activeInputModes", reached_by=("UITextInputMode",)),
)

# The reason codes for each category, with a short reminder of what each is for. Apple's page has the full conditions.
REASONS: Dict[str, Dict[str, str]] = {
    FILES: {
        "DDA9.1": "show file dates to the person using the device",
        "C617.1": "files inside the app's own, app group or CloudKit container",
        "3B52.1": "files or folders the person chose, such as with a document picker",
        "0A2A.1": "third-party SDKs only: a wrapper the app calls",
    },
    BOOT: {
        "35F9.1": "measure time between events in the app, or run timers",
        "8FFB.1": "work out the clock time of events in the app",
        "3D61.1": "an optional bug report the person chooses to send",
    },
    DISK: {
        "85F4.1": "show disk space to the person using the device",
        "E174.1": "check there is room to write files, or delete files when space is low",
        "7D9E.1": "an optional bug report the person chooses to send",
        "B728.1": "health research apps only: warn participants about low space",
    },
    KEYBOARDS: {
        "3EC4.1": "custom keyboard apps only",
        "54BD.1": "show the right interface for the active keyboards, in an app with text fields",
    },
    DEFAULTS: {
        "CA92.1": "settings only this app can read",
        "1C8F.1": "settings shared inside the app's own app group",
        "C56D.1": "third-party SDKs only: a wrapper the app calls",
        "AC6B.1": "managed app settings from an organization's device management",
    },
}

CATEGORIES: Tuple[str, ...] = tuple(REASONS)

# Swift's own runtime, which Xcode copies into an app's Frameworks folder for older systems. It is Apple's code, so the app
# does not declare for it. Every libswift*.dylib that Xcode 26.3 has for iPhone, Apple Watch, Apple TV and Vision Pro.
SWIFT_RUNTIME = frozenset("libswift%s.dylib" % name for name in (
    "ARKit AVFoundation Accelerate AssetsLibrary CallKit CloudKit CompatibilitySpan Contacts Core CoreAudio CoreData CoreFoundation "
    "CoreGraphics CoreImage CoreLocation CoreMedia Darwin Dispatch Foundation GLKit GameplayKit HomeKit Intents MapKit MediaPlayer "
    "Metal MetalKit ModelIO NaturalLanguage Network ObjectiveC Photos QuartzCore SceneKit SpriteKit SwiftOnoneSupport UIKit Vision "
    "WatchKit XCTest _Concurrency os simd").split())
