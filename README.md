# privacy-manifest-scan

A command that checks a built Apple app against its privacy manifests before you upload it. It reads every program inside the app, finds which of Apple's required reason APIs each one uses, and checks that the manifest of the bundle it ships in declares them. It is meant to catch the App Store's ITMS-91053 email before the upload, including for frameworks you link but did not write.

It is written in Python, needs Python 3.9 or later and nothing else, runs on Linux as well as on a Mac, and does not run the app or change it.

It does not write a manifest for you, and a pass is no promise from Apple. It follows Apple's written rule and list, and has not been compared with a real upload. See [Limits](#limits).

## Install

```bash
python3 -m pip install "git+https://github.com/Skeld-LLC/privacy-manifest-scan@0.3.1"
```

This adds the command `privacyscan`. It is not on PyPI. If pip answers "externally-managed-environment", make an environment first: `python3 -m venv ~/privacyscan`, then use `~/privacyscan/bin/python -m pip install ...` and run `~/privacyscan/bin/privacyscan`. Without installing anything, `python3 -m privacyscan` does the same from a copy of this folder.

## Use

```bash
privacyscan MyApp.app              # also an .xcarchive, an .ipa, or a folder that holds an app
privacyscan MyApp.app --json       # for other tools
privacyscan MyApp.app --strict     # fail on warnings too
```

To see it without an app of your own, make one up. The helper of the tests writes a small app whose one program uses `stat`. The tests are not part of the install, so get a copy of the repository:

```bash
git clone https://github.com/Skeld-LLC/privacy-manifest-scan && cd privacy-manifest-scan
python3 -c "from tests.apps import bundle, program; bundle('MyApp.app', program(['_stat']))"
python3 -m privacyscan MyApp.app
```

It prints:

```text
MyApp.app  (manifest: none)
   MyApp.app/MyApp  [iOS]
      uses stat (imported function)
   FAIL: NSPrivacyAccessedAPICategoryFileTimestamp is used (stat) but not declared in MyApp.app/PrivacyInfo.xcprivacy, which does not exist
      Reason codes to choose from:
         DDA9.1  show file dates to the person using the device
         C617.1  files inside the app's own, app group or CloudKit container
         3B52.1  files or folders the person chose, such as with a document picker
         0A2A.1  third-party SDKs only: a wrapper the app calls
FAILED: 1 problem in 1 program checked.
Checked against Apple's list as of 2026-12-22. privacyscan 0.3.1
```

With a manifest that declares it, the same app passes:

```bash
python3 -c "from tests.apps import bundle, manifest; bundle('MyApp.app', privacy=manifest(FileTimestamp=['C617.1']))"
python3 -m privacyscan MyApp.app
```

```text
MyApp.app  (manifest: MyApp.app/PrivacyInfo.xcprivacy)
   MyApp.app/MyApp  [iOS]
      uses stat (imported function)
PASS: 1 program checked, and every required reason API found is declared.
Checked against Apple's list as of 2026-12-22. privacyscan 0.3.1
```

## The four answers

| Answer | Exit code | Meaning |
|---|---|---|
| PASS | 0 | At least one program was read, none was missing or unreadable, and every use found is declared |
| NOT COVERED | 0 | It is a Mac app, and Apple's rule does not name the Mac |
| FAILED | 1 | A problem was found |
| NOT CHECKED | 2 | There was nothing to check, or part of it could not be checked. This is never a pass |

A failure names the manifest to change. When a use is not declared, or a category has no reason code, it also prints Apple's reason codes to choose from.

## What it checks

- **Every program**, found by looking inside the files: the app, frameworks, extensions, Watch apps, App Clips, loose libraries and helpers. Apple asks the bundle that holds a program to declare for it, so each program is checked against the nearest bundle around it. An app's manifest does not cover its frameworks.
- **iPhone, iPad, Apple TV, Apple Watch and Vision Pro**, the platforms Apple's rule names. The uses in a Mac or Mac Catalyst app are listed but not judged, and that goes for everything inside it.
- **What should be there**: an app or extension without the program its Info.plist names is never a pass, and neither is one with a damaged library or a link that leads out of it.
- **The manifest itself**: that it can be read, sits at the top of its bundle, where Apple looks for it, and gives each category at least one reason code that belongs to it.
- `getattrlist`, `fgetattrlist` and `getattrlistat` are listed by Apple under both file timestamps and disk space. Declaring either covers them.

## Where the list comes from

The API names, the categories and the reason codes are Apple's. They are from two pages of Apple's documentation, [NSPrivacyAccessedAPIType](https://developer.apple.com/documentation/bundleresources/app-privacy-configuration/nsprivacyaccessedapitypes/nsprivacyaccessedapitype) and [NSPrivacyAccessedAPITypeReasons](https://developer.apple.com/documentation/bundleresources/app-privacy-configuration/nsprivacyaccessedapitypes/nsprivacyaccessedapitypereasons). The rule about which bundle has to declare is from [Describing use of required reason API](https://developer.apple.com/documentation/bundleresources/describing-use-of-required-reason-api).

The list is in one file, `privacyscan/rules.py`, with the date it was last compared: December 22, 2026. Every result prints that date. On December 26, 2026 the pages still had the same names and the same 17 codes. Apple says that it changes the list from time to time.

Six names are our addition, because they are other names for something on Apple's list: `fileCreationDate`, `stat64`, `fstat64`, `lstat64`, `statfs64` and `fstatfs64`. The output marks them. The short texts beside the reason codes are our reminders. Apple's page has the full conditions, and those are what counts.

## What counts as a use

| In the program | Counts as |
|---|---|
| An imported function, constant or class from the list (`_stat`, `_NSFileModificationDate`, `_OBJC_CLASS_$_NSUserDefaults`), also in a stripped program | A use |
| SwiftUI's `@AppStorage`, which keeps its values in `UserDefaults` | A use |
| A call to a listed Objective-C method (`systemUptime`) | A use |
| The same call, in an app that defines a method of that name itself | A use if the program also reaches the Apple class behind it (`NSProcessInfo`), otherwise a possible use |
| The name only as text, a field or a property | A possible use: a warning, not a failure |

Matching is exact, so a function called `mystat` does not count, and neither does the text "stat".

## Findings

Each finding in the JSON has a `type` from this table, a `level`, the `bundle` and `programs` it is about, the `categories`, `names` and `codes` involved, and a `message` for people.

| Type | Level | Meaning |
|---|---|---|
| `undeclared` | problem | A use the bundle's manifest does not declare |
| `no-reason` | problem | A category declared without a reason code |
| `wrong-reason` | problem | A code that belongs to another category, or is not a code |
| `not-a-category` | problem | Something declared that is not one of Apple's categories |
| `manifest-unreadable` | problem | A manifest that is damaged or not in Apple's format |
| `nothing-to-check` | unchecked | No app, or no program in it |
| `program-missing` | unchecked | The program an Info.plist names is not there. It is a note for a framework, because Xcode leaves the program out when it embeds a static one |
| `unreadable` | unchecked | Something that could not be opened or read in full, is encrypted, or is a link to nowhere or out of the app |
| `info-unreadable` | unchecked | An Info.plist that is damaged, or an app or extension whose Info.plist does not name its program |
| `unknown-reason` | unchecked | A category whose only reason codes are not on the list. Apple may have added them since the list was checked. Beside a code that is on the list, it is a warning |
| `unknown-category` | warning | A category that looks like Apple's and is not on the list |
| `possibly-undeclared` | warning | A possible use that is not declared |
| `not-seen` | note | A category declared with no use found |
| `not-covered` | note | A Mac app, or a bundle with only Mac programs |
| `outside-app` | note | Programs beside the app, in no bundle, so there is no manifest to check them against |
| `static-library` | note | A framework whose program is a static library. Its code is checked in the program it is linked into |
| `apple-runtime` | note | Apple's own Swift runtime files, left out |

In a Mac app every finding is a note.

The JSON also has `verdict` (`pass`, `not-covered`, `fail` or `unchecked`), `programs_checked`, `list_checked`, the tool's `version`, and `format`. The format number goes up when a field is renamed or removed, or changes meaning.

## Limits

- We know of no page where Apple says how its own check works. This tool follows Apple's written rule and list, and has not been compared with a real upload.
- A name built while the app runs, or a function looked up by its text, leaves nothing to find.
- It does not read source code, or static libraries before they are linked. Once linked, their uses count as the app's.
- It checks that a reason code belongs to the category, not that it is the right one for your use.
- It runs on a Mac and on Linux. It has not been tried on Windows.
- In apps built for iOS 13 and earlier, an app's own method named like one of Apple's counts as a use.

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

There are 77 tests. `test_macho_bytes.py` and `test_scan.py` build made-up programs and apps byte by byte and run on Linux and on a Mac. The 8 tests in `test_compiled.py` build real programs with Apple's compilers and are skipped without Xcode's iPhone SDK. One more, about a folder that cannot be opened, is skipped for the administrator (root), who can open everything.

`.github/workflows/test.yml` runs them on Linux with Python 3.9 and 3.13 where GitHub Actions is turned on. Its Mac job is started by hand.

[CHANGELOG.md](CHANGELOG.md) says what changed.

## Similar tools

Looked at on December 26, 2026, in their code:

- [App Privacy Manifest Fixer](https://github.com/crasowas/app_privacy_manifest_fixer) 1.5.0 reads finished apps and adds missing manifests to them. It needs a Mac, changes the app, and looks at the app and its frameworks, not at its extensions.
- [App Store Privacy Manifest Analyzer](https://github.com/crasowas/app_store_required_privacy_manifest_analyser) 1.8.3, by the same author, reads source code and finished programs and reports what is not declared. It needs a Mac and does not change the app.
- [ios_17_required_reason_api_scanner](https://github.com/Wooder/ios_17_required_reason_api_scanner) lists the names it finds in source code or in finished programs. It does not look at manifests, and for finished programs it needs a Mac.
- [xcprivacy](https://pypi.org/project/xcprivacy/) 0.1.0 checks manifests and source code on any computer. It does not look inside finished programs.

This one reads finished apps on a Mac or on Linux and changes nothing. It does not read source code. If you want your manifest written for you, take the first one.

## License

Copyright Skeld LLC.

This tool is under the Mozilla Public License 2.0. The full text is in [LICENSE](LICENSE).

It contains no code by others. The API names and reason codes are Apple's, as described above. Apple did not make or check this tool.
