# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""The same judgment on programs built with Apple's own compilers, to prove that the names in the made-up ones are real.
Needs a Mac with Xcode and its iPhone SDK, and is skipped anywhere else."""

import os
import shutil
import subprocess
import tempfile
import unittest

from privacyscan.scan import FAIL, NOT_COVERED, PASS, scan
from tests.apps import bundle, manifest


def _have_iphone_sdk():
    if os.uname().sysname != "Darwin" or not shutil.which("xcrun"):
        return False
    return subprocess.run(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], capture_output=True).returncode == 0


SWIFTUI = """
import SwiftUI
import UIKit
%s
struct Screen: View {
%s
}
@main struct Main: App { var body: some Scene { WindowGroup { Screen() } } }
"""


@unittest.skipUnless(_have_iphone_sdk(), "needs a Mac with Xcode's iPhone SDK")
class CompiledTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="privacyscan-compiled-")
        self.addCleanup(shutil.rmtree, self.root)

    def build(self, kind, source, *, sdk="iphoneos", targets=("arm64-apple-ios17.0",), extra=()):
        """An app named App whose program is compiled from `source`."""
        app = bundle(os.path.join(self.root, "App.app"))
        file = os.path.join(self.root, "main." + kind)
        with open(file, "w") as f:
            f.write(source)
        built = []
        for i, target in enumerate(targets):
            built.append(os.path.join(self.root, "part%d" % i))
            tool = ["swiftc", "-O", "-parse-as-library"] if kind == "swift" else ["clang", "-O2"]
            more = ["-fobjc-arc", "-framework", "Foundation"] if kind == "m" else []
            run = subprocess.run(["xcrun", "--sdk", sdk, *tool, "-target", target, file, *more, *extra, "-o", built[-1]], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
        if len(built) > 1:
            subprocess.run(["lipo", "-create", *built, "-output", os.path.join(app, "App")], check=True)
        else:
            shutil.copy(built[0], os.path.join(app, "App"))
        return app

    def uses(self, app):
        [program] = scan(app).bundles[0].programs
        return {u.name: u.certainty for u in program.uses}

    def swiftui(self, body, top=""):
        return self.build("swift", SWIFTUI % (top, body))

    def test_app_storage(self):
        app = self.swiftui('@AppStorage("name") private var name = ""\n var body: some View { TextField("Name", text: $name) }')
        self.assertEqual(self.uses(app), {"NSUserDefaults": "used"})
        self.assertEqual(scan(app).verdict, FAIL)
        bundle(app, privacy=manifest(UserDefaults=["CA92.1"]))
        self.assertEqual(scan(app).verdict, PASS)

    def test_each_route_from_swift(self):
        for code, names in {
            'UserDefaults.standard.string(forKey: "k") ?? ""': {"NSUserDefaults"},
            '"\\(ProcessInfo.processInfo.systemUptime)"': {"systemUptime"},
            '"\\(UITextInputMode.activeInputModes.count)"': {"activeInputModes"},
            '"\\(String(describing: try? FileManager.default.attributesOfItem(atPath: "/")[.modificationDate]))"': {"NSFileModificationDate"},
            '"\\(String(describing: try? FileManager.default.attributesOfFileSystem(forPath: "/")[.systemFreeSize]))"': {"NSFileSystemFreeSize"},
            '"\\(String(describing: ((try? FileManager.default.attributesOfItem(atPath: "/")) as NSDictionary?)?.fileModificationDate()))"': {"fileModificationDate"},
            '"\\(String(describing: try? URL(fileURLWithPath: "/").resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate))"':
                {"NSURLContentModificationDateKey"},
            '"\\(mach_absolute_time())"': {"mach_absolute_time"},
        }.items():
            app = self.swiftui("var body: some View { Text(%s) }" % code)
            self.assertEqual(self.uses(app), {n: "used" for n in names}, code)
            self.assertEqual(scan(app).verdict, FAIL)

    def test_an_apps_own_swift_names(self):
        app = self.swiftui(
            "@State private var box = Box()\n var body: some View { Text(box.text) }",
            """
struct DiskInfo: Codable { var systemSize: Int; var fileModificationDate: Date? }
final class Box: ObservableObject {
    @Published var systemUptime = 1.5
    var activeInputModes = ["a"]
    var text: String {
        let info = try? JSONDecoder().decode(DiskInfo.self, from: Data("{\\"systemSize\\": 1}".utf8))
        return "\\(systemUptime) \\(activeInputModes) \\(String(describing: info))"
    }
}
""")
        self.assertNotIn("used", self.uses(app).values(), self.uses(app))
        self.assertEqual(scan(app).verdict, PASS)

    def test_an_apps_own_objective_c_method(self):
        source = """
#import <Foundation/Foundation.h>
@interface Clock : NSObject
- (NSString *)systemUptime;
@end
@implementation Clock
- (NSString *)systemUptime { return @"n/a"; }
@end
int main(void) { @autoreleasepool { NSLog(@"%@", [[Clock new] systemUptime]); } return 0; }
"""
        self.assertEqual(self.uses(self.build("m", source)), {"systemUptime": "possible"})

    def test_a_real_call_beside_other_methods(self):
        source = """
#import <Foundation/Foundation.h>
@interface Clock : NSObject
- (double)now;
@end
@implementation Clock
- (double)now { return NSProcessInfo.processInfo.systemUptime; }
@end
int main(void) { @autoreleasepool { NSLog(@"%f", [[Clock new] now]); } return 0; }
"""
        for target in ("arm64-apple-ios17.0", "arm64-apple-ios12.0", "arm64e-apple-ios17.0"):
            self.assertEqual(self.uses(self.build("m", source, targets=(target,))), {"systemUptime": "used"}, target)

    WRAPPER = """
#import <Foundation/Foundation.h>
#include <sys/stat.h>
@interface Clock : NSObject
- (double)systemUptime;
@end
@implementation Clock
- (double)systemUptime { return NSProcessInfo.processInfo.systemUptime; }
@end
int main(void) { @autoreleasepool {
    struct stat s;
    [NSUserDefaults.standardUserDefaults setBool:stat("/", &s) == 0 forKey:@"k"];
    NSLog(@"%f", [[Clock new] systemUptime]);
} return 0; }
"""

    def test_stripped_with_apples_tool_and_an_own_method_around_apples(self):
        expected = {"NSUserDefaults": "used", "stat": "used", "systemUptime": "used"}
        for target in ("arm64-apple-ios17.0", "arm64-apple-ios12.0"):
            for options in (None, [], ["-x"], ["-rSTx"]):
                app = self.build("m", self.WRAPPER, targets=(target,))
                if options is not None:
                    run = subprocess.run(["xcrun", "strip", *options, os.path.join(app, "App")], capture_output=True, text=True)
                    self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual(self.uses(app), expected, (target, options))

    C = """
#include <sys/stat.h>
#include <sys/mount.h>
#include <stdio.h>
int mystat(int x) { return x + 1; }
int main(void) { struct stat s; struct statfs f; puts("lstat"); return stat("/", &s) + statfs("/", &f) + mystat(1); }
"""

    def test_c_functions(self):
        app = self.build("c", self.C)
        self.assertEqual(self.uses(app), {"stat": "used", "statfs": "used"})
        self.assertEqual(scan(app).verdict, FAIL)
        self.assertEqual(scan(app).bundles[0].programs[0].platforms, ["iOS"])

    def test_mac_programs(self):
        app = self.build("c", self.C, sdk="macosx", targets=("arm64-apple-macos13.0", "x86_64-apple-macos13.0"))
        self.assertEqual(self.uses(app), {"stat": "used", "statfs": "used"})
        self.assertEqual(scan(app).verdict, NOT_COVERED)
        intel = self.build("c", self.C, sdk="macosx", targets=("x86_64-apple-macos13.0",))
        self.assertEqual(self.uses(intel), {"stat": "used", "statfs": "used"})


if __name__ == "__main__":
    unittest.main()
