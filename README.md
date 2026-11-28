# DroidSeeker

**DroidSeeker** is an Android app activity & privacy monitor — a standalone,
original Python command-line tool that analyses activity data you export from
your **own** device and tells you, in plain English, what each app has been
doing behind your back.

> **AUTHORIZED USE ONLY** — only analyse apps and data from devices you own
> or have written permission to test. Never analyse data taken from someone
> else's device without their consent.

## What it does

Give DroidSeeker a logcat excerpt, an app-ops dump, a permission list, a
network-connection log, or a JSON event export from your own phone. It will:

1. **Parse and normalise** the input (auto-detects the format, or use
   `--format` to pick one).
2. **Score privacy behaviour per app** (0–100, grade A–F, risk Low → Critical):
   - permissions **used vs declared** (used-but-not-declared, over-declared)
   - background activity (share of events, night-time 00:00–05:00 activity)
   - sensitive data access (location, contacts, SMS, call log, microphone,
     camera, clipboard, device identifiers, calendar, body sensors)
   - trackers / analytics SDK domains contacted (40+ known vendors)
   - data-exfiltration hints (sensitive read followed within 60 s by an
     upload, large uploads to a single host, many distinct hosts)
   - burst access (10+ sensitive reads within 60 s) and denied-then-retried
     permissions (asked again after you said no).
3. **Flag suspicious behaviour** with a severity, a plain-English explanation
   of *why it matters*, and a concrete *fix* (which setting to change).
4. Output a **text report or JSON** (`--format-json`), and support **CI mode**
   (`--ci` exits 2 when any app is High or Critical risk).

## Origin / credit

DroidSeeker is an **original Python implementation** written from the public
concept of **[Jiumi](https://github.com/ybblab/Jiumi)** by ybblab — an
open-source Android app activity & privacy monitor (Kotlin, Apache-2.0, no
root required) that reads AppOps records, connection tables, system traces
and event logs on-device. Jiumi is an on-device Android app; DroidSeeker is a
separate, offline desktop analyser for data you export yourself. No Jiumi
code was copied. Jiumi had **1,774 stars** on GitHub when checked on
2026-11-28 (live README fetch; the count will have changed since).

## Requirements

- Python 3.9+ — **standard library only**, no third-party packages.

## Install

```bash
git clone <your-repo-url>   # repo to create: DroidSeeker
cd DroidSeeker
python3 droidseeker.py --version
```

No installation step is needed; `droidseeker.py` is a single self-contained
script. Make it executable if you like: `chmod +x droidseeker.py`.

## Usage

```bash
# Auto-detect format, text report (file or stdin)
python3 droidseeker.py -i fixtures/sample_logcat.txt
cat my-logcat.txt | python3 droidseeker.py

# Pick a format explicitly
python3 droidseeker.py -i dump.txt --format appops
python3 droidseeker.py -i perms.txt --format permissions
python3 droidseeker.py -i net.log --format network
python3 droidseeker.py -i events.json --format json

# JSON report, or write to a file
python3 droidseeker.py -i fixtures/sample_logcat.txt --format-json
python3 droidseeker.py -i fixtures/sample_logcat.txt -o report.txt

# Only one app
python3 droidseeker.py -i fixtures/sample_logcat.txt --app com.example.flashlight

# CI mode: exit 2 if any app is High/Critical (0 otherwise)
python3 droidseeker.py -i dump.txt --ci
python3 droidseeker.py -i dump.txt --ci --min-score 80   # also fail below 80
```

### Getting data from your own device (examples)

```bash
# Logcat (needs adb / developer options on your own phone)
adb logcat -d > logcat.txt

# App-ops for one app
adb shell cmd appops get --package com.example.app > appops.txt

# Permissions
adb shell dumpsys package com.example.app > perms.txt
```

Only run these on a device you own or have permission to test.

## Example output

```
DroidSeeker — Android app activity & privacy report
Apps analysed: 2  |  Events: 12  |  Findings: 6 (critical 0, high 2, ...)  |  Worst risk: High

## com.example.flashlight
Privacy score: 54/100 (grade D)  |  Risk: High  |  Events: 10  |  Background: 6 (60%)
Categories: location x6, contacts x3, camera x1
Findings:
  [HIGH] BACKGROUND_SENSITIVE_ACCESS: Accessed sensitive data in the background (6 times)
    Why: This app read camera, contacts, location while it was not on screen. ...
    Fix: Open Settings > Apps > this app > Permissions and remove background access ...
```

## How scoring works

- Every app starts at **100**. Each finding deducts points by severity:
  Critical −25, High −15, Medium −8, Low −3 (floor 0).
- Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F < 40.
- Risk: **Critical** if score < 40; **High** if score < 60 or any High finding;
  **Medium** if score < 85; otherwise **Low**.
- Tunable thresholds live at the top of `droidseeker.py`
  (`BURST_WINDOW_SECONDS`, `EXFIL_WINDOW_SECONDS`, `EXFIL_MIN_BYTES`,
  `MANY_DOMAINS`, `DENIED_RETRY_MIN`, night hours 00:00–05:00).

## Findings reference

| Code | Severity | Meaning |
| --- | --- | --- |
| `BACKGROUND_SENSITIVE_ACCESS` | High | Sensitive data read while the app was not on screen |
| `CLIPBOARD_READ_BACKGROUND` | High | Clipboard read in the background (may hold passwords/codes) |
| `DENIED_PERMISSION_RETRY` | High | Kept asking for a permission after it was denied (3+ times) |
| `UNDECLARED_PERMISSION_USE` | High | Used a permission that is not in its declared list |
| `POSSIBLE_EXFILTRATION` | High | Sensitive read followed within 60 s by a network upload |
| `BURST_ACCESS` | High | 10+ sensitive reads within 60 s |
| `MANY_TRACKERS` | High | Contacted 3+ different tracker SDKs |
| `CLIPBOARD_READ` | Medium | Clipboard read while in use |
| `TRACKER_CONTACT` | Medium | Contacted a known tracker/analytics service |
| `MANY_DOMAINS` | Medium | Connected to 10+ different hosts |
| `LARGE_UPLOAD` | Medium | Uploaded 1 MB+ to a single host |
| `NIGHT_BACKGROUND_ACTIVITY` | Medium | Sensitive background access 00:00–05:00 |
| `BACKGROUND_HEAVY` | Medium | Over 50% of activity in the background |
| `DEVICE_IDENTIFIER_ACCESS` | Medium | Read phone/device identifiers |
| `FOREGROUND_SENSITIVE_ACCESS` | Low | Sensitive data read while in use |
| `DENIED_PERMISSION` | Low | A permission request was refused (the denial is working) |
| `OVERDECLARED_PERMISSIONS` | Low | Declares dangerous permissions it never used |
| `LARGE_TOTAL_UPLOAD` | Low | 5 MB+ uploaded in total |

## Tests

```bash
python3 -m unittest test_droidseeker -v
```

89 tests, all passing. They cover the op catalogue, timestamp parsing, all
five input parsers, format detection, tracker identification, grading/risk
boundaries, every finding rule (including negative cases), multi-app
summaries, text/JSON rendering, and the CLI end-to-end (exit codes,
`--ci`, `--app`, `--format-json`, output files, stdin).

## Fixtures

`fixtures/` holds small **synthetic** samples (fictional apps and hosts, for
testing only): `sample_logcat.txt`, `sample_appops.txt`,
`sample_permissions.txt`, `sample_network.txt`, `sample_events.json`.

## Limitations

- DroidSeeker analyses **exported data only**; it cannot read anything live
  off a phone by itself, and it cannot see message contents, passwords or
  network payload bodies — only that an access or connection happened.
- Short-lived connections and file reads may leave no signal in the source
  data; absence of a finding is not proof an app is clean.
- Tracker identification is a substring list of well-known SDK domains; new
  or renamed trackers will be missed, and a first-party domain that shares a
  suffix could be mislabelled — check the domain list in the report.
- Timestamps without a year (logcat `MM-DD` form) are assumed to be 2026.

## License

Apache License 2.0 — see `LICENSE`. Original work; concept credit to
[ybblab/Jiumi](https://github.com/ybblab/Jiumi) (Apache-2.0).
