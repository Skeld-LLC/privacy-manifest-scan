# Changes

0.3.1 is the first public version. The versions before it were used only inside our own apps and can't be downloaded. Their entries stay because the reasons behind the code are in them.

## 0.3.1 (Dec 26, 2026)

- The first public version, under the Mozilla Public License 2.0.
- The code is the same as in 0.3.0, apart from the version number, the license notice that takes the place of the old copyright line, and spelling: the reminder for AC6B.1 says "organization's", and three comments changed. No test was changed or removed.
- `pyproject.toml` names the license, which needs setuptools 77 or later to build. pip gets that by itself.
- README: how to install it, a sample you can run without an app of your own, where Apple's list comes from, and a new comparison with similar tools.

## 0.3.0 (Dec 22, 2026)

Fixes for wrong passes and wrong failures in 0.2.0, and a new output format.

### Breaking
- **A new exit code meaning.** 2 now means "not checked": nothing to check, or part of the app could not be read. Before, a wrong folder, an archive or a missing program exited 0. A script that treats any code other than 0 as a failure needs no change.
- **The JSON is new.** One object with a verdict, the bundles and typed findings, in place of a list of bundles with sentences. The made-up `#no-reason` category is gone.
- **From Python**, use `privacyscan.scan.scan(path)`. `scan_bundle` and `declared_categories` are gone.

### Wrong passes fixed
- An empty folder, a missing or damaged program or Info.plist, a link that leads out of the app and an encrypted App Store download no longer pass.
- Archives (`.xcarchive`), `.ipa` files and folders that hold apps are searched, all of them, for every app.
- Watch apps, App Clips, helper programs and anything else that runs are checked. Programs are found by their contents, not by folder name.
- SwiftUI's `@AppStorage` counts as `UserDefaults`.
- A stripped program is read in full. Stripping removes names from the table the scanner used to rely on, so it now reads the ones the system itself uses too.
- A manifest in the wrong place in an iPhone app no longer counts.
- A category whose only reason code is not on Apple's list is "not checked".

### Wrong failures fixed
- A loose library is checked against the bundle around it, as Apple's rule says.
- Mac apps are listed but not judged. Apple's rule does not name the Mac. On Intel, `stat$INODE64` is now read as `stat`.
- An app's own fields, properties, methods and texts that share a name with Apple's are a warning, not a failure. For methods this compares what each program calls with what the app defines.
- A well-formed reason code or category that is not on the list no longer fails, because Apple may have added it. The message gives the list's date.
- Apple's own Swift runtime files are left out, with a note.
- `getattrlist` and its two relatives, undeclared, are one problem instead of two.

### Better
- `--strict` fails on warnings too.
- `.ipa` files and zips made by Apple's tools open with accented names intact.
- A failure names the file to change, lists the reason codes to choose from, and points out a declaration in an SDK's resource folder, which Apple may not count.
- A crash in the scanner exits 2, not 1.
- Reading a program with a large name table takes well under a second. It took over a minute.
- One list for all names. Those that are not on Apple's page are marked as ours.
- It can be installed with pip, and GitHub runs the tests on every push to `main`. Tests no longer need a Mac, except those that use Apple's compilers.

Tests: the twelve old ones were rewritten for the new output. What they checked is still checked.

## 0.2.0 (Dec 11, 2026)
- The names and reason codes match Apple's page: `getattrlist` counts under disk space too, and `NSURLContentAccessDateKey` is gone.
- A reason code that Apple does not list for the category fails.

## 0.1.0 (Dec 11, 2026)
- First version: every framework and extension in a built app against its own manifest, read directly from the compiled programs.
