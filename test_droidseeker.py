#!/usr/bin/env python3
"""Tests for DroidSeeker. Run: python3 -m unittest test_droidseeker -v"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import droidseeker as ds

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def ev(package, op="", kind="access", background=False, **kw):
    return ds.Event(package=package, op=op, kind=kind,
                    background=background, **kw)


def ts(hour, minute=0, second=0):
    return datetime(2026, 11, 28, hour, minute, second)


class TestClassifyOp(unittest.TestCase):
    def test_location_ops(self):
        self.assertEqual(ds.classify_op("ACCESS_FINE_LOCATION"), ("location", 9))
        self.assertEqual(ds.classify_op("ACCESS_COARSE_LOCATION"), ("location", 7))

    def test_contacts_sms_calls(self):
        self.assertEqual(ds.classify_op("READ_CONTACTS")[0], "contacts")
        self.assertEqual(ds.classify_op("READ_SMS")[0], "sms")
        self.assertEqual(ds.classify_op("READ_CALL_LOG")[0], "call_log")

    def test_mic_camera(self):
        self.assertEqual(ds.classify_op("RECORD_AUDIO")[0], "microphone")
        self.assertEqual(ds.classify_op("CAMERA")[0], "camera")

    def test_android_permission_prefix_stripped(self):
        self.assertEqual(ds.classify_op("android.permission.CAMERA"),
                         ds.classify_op("CAMERA"))

    def test_clipboard_and_device_id(self):
        self.assertEqual(ds.classify_op("READ_CLIPBOARD")[0], "clipboard")
        self.assertEqual(ds.classify_op("READ_PHONE_STATE")[0], "device_id")

    def test_storage_calendar_sensors(self):
        self.assertEqual(ds.classify_op("READ_EXTERNAL_STORAGE")[0], "storage")
        self.assertEqual(ds.classify_op("READ_CALENDAR")[0], "calendar")
        self.assertEqual(ds.classify_op("BODY_SENSORS")[0], "body_sensors")

    def test_empty_op(self):
        self.assertEqual(ds.classify_op(""), ("other", 0))

    def test_unknown_op_heuristic_location(self):
        cat, w = ds.classify_op("SOME_NEW_LOCATION_THING")
        self.assertEqual(cat, "location")

    def test_unknown_op_falls_back_other(self):
        cat, _ = ds.classify_op("FOO_BAR_BAZ")
        self.assertEqual(cat, "other")

    def test_case_insensitive(self):
        self.assertEqual(ds.classify_op("camera"), ds.classify_op("CAMERA"))


class TestParseTimestamp(unittest.TestCase):
    def test_iso(self):
        self.assertEqual(ds.parse_timestamp("2026-11-28T10:00:01"),
                         datetime(2026, 11, 28, 10, 0, 1))

    def test_logcat_month_day(self):
        dt = ds.parse_timestamp("11-28 10:00:01.123")
        self.assertEqual((dt.month, dt.day, dt.hour), (11, 28, 10))

    def test_time_only(self):
        dt = ds.parse_timestamp("10:00:01")
        self.assertEqual((dt.hour, dt.minute, dt.second), (10, 0, 1))

    def test_epoch(self):
        dt = ds.parse_timestamp("1790000000")
        self.assertIsInstance(dt, datetime)

    def test_garbage_returns_none(self):
        self.assertIsNone(ds.parse_timestamp("not a date"))
        self.assertIsNone(ds.parse_timestamp(""))
        self.assertIsNone(ds.parse_timestamp(None))


class TestParseLogcat(unittest.TestCase):
    def test_appops_style_line(self):
        line = ("11-28 10:00:01.123  1234  1234 D AppOps: "
                "package=com.example.app op=ACCESS_FINE_LOCATION background=true")
        events = ds.parse_logcat(line)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].package, "com.example.app")
        self.assertEqual(events[0].op, "ACCESS_FINE_LOCATION")
        self.assertTrue(events[0].background)
        self.assertIsNotNone(events[0].timestamp)

    def test_simple_line(self):
        events = ds.parse_logcat("10:00:01 com.example.app READ_CONTACTS")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].op, "READ_CONTACTS")
        self.assertFalse(events[0].background)

    def test_denied_line(self):
        events = ds.parse_logcat("10:00:01 com.example.app CAMERA denied")
        self.assertEqual(events[0].kind, "denied")
        self.assertFalse(events[0].granted)

    def test_line_without_package_skipped(self):
        self.assertEqual(ds.parse_logcat("10:00:01 just some random text"), [])

    def test_empty_input(self):
        self.assertEqual(ds.parse_logcat(""), [])
        self.assertEqual(ds.parse_logcat("\n\n"), [])

    def test_fixture_file(self):
        with open(os.path.join(FIXTURES, "sample_logcat.txt")) as fh:
            events = ds.parse_logcat(fh.read())
        self.assertGreaterEqual(len(events), 10)
        pkgs = {e.package for e in events}
        self.assertIn("com.example.flashlight", pkgs)
        self.assertIn("com.example.notes", pkgs)


class TestParseAppOps(unittest.TestCase):
    def test_allow_and_deny(self):
        text = ("Uid 10123: package com.example.app\n"
                "  ACCESS_FINE_LOCATION: allow; time=+1h ago\n"
                "  CAMERA: deny; time=+2h ago\n")
        events = ds.parse_appops(text)
        self.assertEqual(len(events), 2)
        by_op = {e.op: e for e in events}
        self.assertTrue(by_op["ACCESS_FINE_LOCATION"].granted)
        self.assertEqual(by_op["CAMERA"].kind, "denied")

    def test_ignore_counts_as_denied(self):
        text = ("Uid 10123: package com.example.app\n"
                "  READ_CONTACTS: ignore; time=+1h ago\n")
        events = ds.parse_appops(text)
        self.assertEqual(events[0].kind, "denied")

    def test_no_package_no_events(self):
        self.assertEqual(ds.parse_appops("ACCESS_FINE_LOCATION: allow\n"), [])

    def test_fixture_file(self):
        with open(os.path.join(FIXTURES, "sample_appops.txt")) as fh:
            events = ds.parse_appops(fh.read())
        self.assertGreaterEqual(len(events), 4)


class TestParsePermissions(unittest.TestCase):
    def test_granted_true(self):
        text = ("package: com.example.app\n"
                "  android.permission.CAMERA: granted=true\n")
        events = ds.parse_permissions(text)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].op, "CAMERA")
        self.assertTrue(events[0].granted)
        self.assertEqual(events[0].kind, "permission")

    def test_requested_list(self):
        text = ("package: com.example.app\n"
                "  requested permissions:\n"
                "    android.permission.READ_SMS\n")
        events = ds.parse_permissions(text)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].op, "READ_SMS")
        self.assertIsNone(events[0].granted)

    def test_fixture_file(self):
        with open(os.path.join(FIXTURES, "sample_permissions.txt")) as fh:
            events = ds.parse_permissions(fh.read())
        self.assertGreaterEqual(len(events), 4)


class TestParseNetwork(unittest.TestCase):
    def test_arrow_ip_line(self):
        events = ds.parse_network(
            "10:00:01 com.example.app -> 142.250.1.1:443 tcp sent=2048 recv=8192")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].ip, "142.250.1.1")
        self.assertEqual(events[0].port, 443)
        self.assertEqual(events[0].bytes_sent, 2048)
        self.assertEqual(events[0].bytes_received, 8192)
        self.assertEqual(events[0].kind, "network")

    def test_https_url_line(self):
        events = ds.parse_network(
            "10:00:01 com.example.app https://tracking.example.net/x sent=100 recv=50")
        self.assertEqual(events[0].domain, "tracking.example.net")

    def test_non_network_line_skipped(self):
        self.assertEqual(ds.parse_network("10:00:01 com.example.app hello world"), [])

    def test_fixture_file(self):
        with open(os.path.join(FIXTURES, "sample_network.txt")) as fh:
            events = ds.parse_network(fh.read())
        self.assertGreaterEqual(len(events), 5)


class TestParseJson(unittest.TestCase):
    def test_list_of_events(self):
        events = ds.parse_json_events(
            '[{"package": "com.example.app", "op": "CAMERA", '
            '"timestamp": "2026-11-28T10:00:01", "background": true}]')
        self.assertEqual(len(events), 1)
        self.assertTrue(events[0].background)
        self.assertEqual(events[0].timestamp, datetime(2026, 11, 28, 10, 0, 1))

    def test_events_wrapper_object(self):
        events = ds.parse_json_events(
            '{"events": [{"package": "com.example.app", "op": "CAMERA"}]}')
        self.assertEqual(len(events), 1)

    def test_invalid_json_returns_empty(self):
        self.assertEqual(ds.parse_json_events("not json"), [])
        self.assertEqual(ds.parse_json_events('{"a": 1}'), [])

    def test_fixture_file(self):
        with open(os.path.join(FIXTURES, "sample_events.json")) as fh:
            events = ds.parse_json_events(fh.read())
        self.assertEqual(len(events), 5)


class TestDetectFormat(unittest.TestCase):
    def test_json_detected(self):
        self.assertEqual(ds.detect_format('[{"package": "a.b.c"}]'), "json")

    def test_appops_detected(self):
        self.assertEqual(ds.detect_format(
            "Uid 1: package a.b.c\n  CAMERA: allow; time=+1h ago"), "appops")

    def test_permissions_detected(self):
        self.assertEqual(ds.detect_format(
            "android.permission.CAMERA: granted=true"), "permissions")

    def test_network_detected(self):
        self.assertEqual(ds.detect_format(
            "10:00:01 a.b.c -> 1.2.3.4:443 tcp sent=1\n"
            "10:00:02 a.b.c -> 5.6.7.8:443 tcp sent=1"), "network")

    def test_logcat_default(self):
        self.assertEqual(ds.detect_format(
            "11-28 10:00:01 a.b.c CAMERA"), "logcat")


class TestParseInput(unittest.TestCase):
    def test_explicit_format(self):
        events = ds.parse_input("10:00:01 a.b.c CAMERA", fmt="logcat")
        self.assertEqual(len(events), 1)

    def test_auto_detect_json(self):
        events = ds.parse_input(
            '[{"package": "a.b.c", "op": "CAMERA"}]', fmt="auto")
        self.assertEqual(len(events), 1)

    def test_mixed_content_fallback(self):
        text = ("10:00:01 a.b.c CAMERA\n"
                "10:00:02 a.b.c -> 1.2.3.4:443 tcp sent=10 recv=5\n")
        events = ds.parse_input(text, fmt="logcat")
        self.assertGreaterEqual(len(events), 1)


class TestTrackerIdentification(unittest.TestCase):
    def test_known_trackers(self):
        self.assertEqual(ds.identify_tracker("google-analytics.com"),
                         "Google Analytics")
        self.assertEqual(ds.identify_tracker("ssl.google-analytics.com"),
                         "Google Analytics")
        self.assertEqual(ds.identify_tracker("graph.facebook.com"),
                         "Meta/Facebook Graph")
        self.assertEqual(ds.identify_tracker("api.appsflyer.com"), "AppsFlyer")

    def test_unknown_domain(self):
        self.assertEqual(ds.identify_tracker("example.org"), "")
        self.assertEqual(ds.identify_tracker(""), "")


class TestGrading(unittest.TestCase):
    def test_grade_boundaries(self):
        self.assertEqual(ds.grade_for_score(100), "A")
        self.assertEqual(ds.grade_for_score(90), "A")
        self.assertEqual(ds.grade_for_score(89), "B")
        self.assertEqual(ds.grade_for_score(75), "B")
        self.assertEqual(ds.grade_for_score(60), "C")
        self.assertEqual(ds.grade_for_score(40), "D")
        self.assertEqual(ds.grade_for_score(0), "F")

    def test_risk_boundaries(self):
        self.assertEqual(ds.risk_for_score(95, False, False), "Low")
        self.assertEqual(ds.risk_for_score(70, False, False), "Medium")
        self.assertEqual(ds.risk_for_score(50, False, False), "High")
        self.assertEqual(ds.risk_for_score(95, False, True), "High")
        self.assertEqual(ds.risk_for_score(95, True, False), "Critical")
        self.assertEqual(ds.risk_for_score(30, False, False), "Critical")


class TestAnalyzeCleanApp(unittest.TestCase):
    def test_clean_app_scores_100(self):
        events = [ev("com.example.notes", "READ_EXTERNAL_STORAGE",
                     timestamp=ts(10))]
        rep = ds.analyze_app("com.example.notes", events)
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.grade, "A")
        self.assertEqual(rep.risk, "Low")
        self.assertEqual(rep.findings, [])

    def test_empty_app(self):
        rep = ds.analyze_app("com.example.empty", [])
        self.assertEqual(rep.score, 100)
        self.assertEqual(rep.total_events, 0)


class TestAnalyzeFindings(unittest.TestCase):
    def test_background_sensitive_is_high(self):
        events = [ev("com.example.app", "ACCESS_FINE_LOCATION",
                     background=True, timestamp=ts(10))]
        rep = ds.analyze_app("com.example.app", events)
        codes = [f.code for f in rep.findings]
        self.assertIn("BACKGROUND_SENSITIVE_ACCESS", codes)
        sev = {f.code: f.severity for f in rep.findings}
        self.assertEqual(sev["BACKGROUND_SENSITIVE_ACCESS"], "high")
        self.assertEqual(rep.risk, "High")

    def test_foreground_sensitive_is_low(self):
        events = [ev("com.example.app", "READ_CONTACTS", timestamp=ts(10))]
        rep = ds.analyze_app("com.example.app", events)
        self.assertIn("FOREGROUND_SENSITIVE_ACCESS",
                      [f.code for f in rep.findings])

    def test_clipboard_background_is_high(self):
        events = [ev("com.example.app", "READ_CLIPBOARD",
                     background=True, timestamp=ts(10))]
        rep = ds.analyze_app("com.example.app", events)
        self.assertIn("CLIPBOARD_READ_BACKGROUND",
                      [f.code for f in rep.findings])

    def test_clipboard_foreground_is_medium(self):
        events = [ev("com.example.app", "READ_CLIPBOARD", timestamp=ts(10))]
        rep = ds.analyze_app("com.example.app", events)
        sev = {f.code: f.severity for f in rep.findings}
        self.assertEqual(sev.get("CLIPBOARD_READ"), "medium")

    def test_denied_retry_is_high(self):
        events = [ev("com.example.app", "CAMERA", kind="denied",
                     timestamp=ts(10, m) ) for m in range(3)]
        rep = ds.analyze_app("com.example.app", events)
        self.assertIn("DENIED_PERMISSION_RETRY",
                      [f.code for f in rep.findings])

    def test_single_denial_is_low(self):
        events = [ev("com.example.app", "CAMERA", kind="denied",
                     timestamp=ts(10))]
        rep = ds.analyze_app("com.example.app", events)
        self.assertIn("DENIED_PERMISSION",
                      [f.code for f in rep.findings])

    def test_undeclared_use_flagged(self):
        events = [
            ev("com.example.app", "CAMERA", kind="permission", granted=True),
            ev("com.example.app", "READ_SMS", timestamp=ts(10)),
        ]
        rep = ds.analyze_app("com.example.app", events)
        self.assertIn("READ_SMS", rep.undeclared_used)
        self.assertIn("UNDECLARED_PERMISSION_USE",
                      [f.code for f in rep.findings])

    def test_overdeclared_flagged(self):
        events = [
            ev("com.example.app", "READ_SMS", kind="permission"),
            ev("com.example.app", "ACCESS_FINE_LOCATION", kind="permission"),
            ev("com.example.app", "READ_EXTERNAL_STORAGE", timestamp=ts(10)),
        ]
        rep = ds.analyze_app("com.example.app", events)
        self.assertIn("READ_SMS", rep.overdeclared)
        self.assertIn("OVERDECLARED_PERMISSIONS",
                      [f.code for f in rep.findings])

    def test_many_trackers_is_high(self):
        events = [
            ev("com.example.app", kind="network", domain="google-analytics.com"),
            ev("com.example.app", kind="network", domain="graph.facebook.com"),
            ev("com.example.app", kind="network", domain="api.appsflyer.com"),
        ]
        rep = ds.analyze_app("com.example.app", events)
        self.assertIn("MANY_TRACKERS", [f.code for f in rep.findings])
        self.assertEqual(len(rep.trackers), 3)

    def test_single_tracker_is_medium(self):
        events = [ev("com.example.app", kind="network",
                     domain="google-analytics.com")]
        rep = ds.analyze_app("com.example.app", events)
        sev = {f.code: f.severity for f in rep.findings}
        self.assertEqual(sev.get("TRACKER_CONTACT"), "medium")

    def test_many_domains(self):
        events = [ev("com.example.app", kind="network", domain=f"host{i}.example.com")
                  for i in range(12)]
        rep = ds.analyze_app("com.example.app", events)
        self.assertIn("MANY_DOMAINS", [f.code for f in rep.findings])

    def test_exfiltration_pattern(self):
        events = [
            ev("com.example.app", "ACCESS_FINE_LOCATION",
               background=True, timestamp=ts(10, 0, 0)),
            ev("com.example.app", kind="network", domain="evil.example.com",
               bytes_sent=5000, timestamp=ts(10, 0, 30)),
        ]
        rep = ds.analyze_app("com.example.app", events)
        self.assertIn("POSSIBLE_EXFILTRATION",
                      [f.code for f in rep.findings])

    def test_no_exfiltration_when_upload_before_read(self):
        events = [
            ev("com.example.app", kind="network", domain="evil.example.com",
               bytes_sent=5000, timestamp=ts(10, 0, 0)),
            ev("com.example.app", "ACCESS_FINE_LOCATION",
               background=True, timestamp=ts(10, 5, 0)),
        ]
        rep = ds.analyze_app("com.example.app", events)
        self.assertNotIn("POSSIBLE_EXFILTRATION",
                         [f.code for f in rep.findings])

    def test_large_upload(self):
        events = [ev("com.example.app", kind="network",
                     domain="backup.example.com",
                     bytes_sent=2 * 1024 * 1024, timestamp=ts(10))]
        rep = ds.analyze_app("com.example.app", events)
        self.assertIn("LARGE_UPLOAD", [f.code for f in rep.findings])

    def test_burst_access(self):
        events = [ev("com.example.app", "READ_CONTACTS",
                     timestamp=ts(10, 0, s)) for s in range(12)]
        rep = ds.analyze_app("com.example.app", events)
        self.assertIn("BURST_ACCESS", [f.code for f in rep.findings])

    def test_night_background_activity(self):
        events = [ev("com.example.app", "ACCESS_FINE_LOCATION",
                     background=True, timestamp=ts(2, 30))]
        rep = ds.analyze_app("com.example.app", events)
        self.assertIn("NIGHT_BACKGROUND_ACTIVITY",
                      [f.code for f in rep.findings])

    def test_daytime_not_night(self):
        events = [ev("com.example.app", "ACCESS_FINE_LOCATION",
                     background=True, timestamp=ts(12, 30))]
        rep = ds.analyze_app("com.example.app", events)
        self.assertNotIn("NIGHT_BACKGROUND_ACTIVITY",
                         [f.code for f in rep.findings])

    def test_background_heavy(self):
        events = [ev("com.example.app", "READ_EXTERNAL_STORAGE",
                     background=True, timestamp=ts(10, m)) for m in range(6)]
        rep = ds.analyze_app("com.example.app", events)
        self.assertIn("BACKGROUND_HEAVY", [f.code for f in rep.findings])

    def test_device_id_access(self):
        events = [ev("com.example.app", "READ_PHONE_STATE", timestamp=ts(10))]
        rep = ds.analyze_app("com.example.app", events)
        self.assertIn("DEVICE_IDENTIFIER_ACCESS",
                      [f.code for f in rep.findings])

    def test_findings_sorted_by_severity(self):
        events = [
            ev("com.example.app", "READ_CLIPBOARD", timestamp=ts(10)),
            ev("com.example.app", "ACCESS_FINE_LOCATION",
               background=True, timestamp=ts(10, 1)),
        ]
        rep = ds.analyze_app("com.example.app", events)
        ranks = [ds.SEVERITY_RANK[f.severity] for f in rep.findings]
        self.assertEqual(ranks, sorted(ranks, reverse=True))

    def test_score_never_below_zero(self):
        events = []
        for i in range(30):
            events.append(ev("com.example.app", "READ_SMS",
                             background=True, timestamp=ts(2, 0, i % 60)))
            events.append(ev("com.example.app", kind="network",
                             domain=f"tracker{i}.example.com"))
        rep = ds.analyze_app("com.example.app", events)
        self.assertGreaterEqual(rep.score, 0)

    def test_every_finding_has_fix_and_explanation(self):
        with open(os.path.join(FIXTURES, "sample_logcat.txt")) as fh:
            events = ds.parse_logcat(fh.read())
        result = ds.analyze(events)
        for rep in result["apps"].values():
            for f in rep.findings:
                self.assertTrue(f.explanation, f.code)
                self.assertTrue(f.fix, f.code)
                self.assertIn(f.severity, ("low", "medium", "high", "critical"))


class TestAnalyzeMultiApp(unittest.TestCase):
    def test_summary_counts(self):
        events = [
            ev("com.example.a", "CAMERA", background=True, timestamp=ts(10)),
            ev("com.example.b", "READ_EXTERNAL_STORAGE", timestamp=ts(10)),
        ]
        result = ds.analyze(events)
        self.assertEqual(result["summary"]["apps_analysed"], 2)
        self.assertEqual(result["summary"]["total_events"], 2)
        self.assertEqual(result["summary"]["worst_risk"], "High")

    def test_to_dict_roundtrip(self):
        events = [ev("com.example.a", "CAMERA", background=True, timestamp=ts(10))]
        result = ds.analyze(events)
        d = result["apps"]["com.example.a"].to_dict()
        self.assertEqual(d["package"], "com.example.a")
        self.assertIn("findings", d)
        json.dumps(d)  # must be JSON-serialisable


class TestRendering(unittest.TestCase):
    def _result(self):
        events = [ev("com.example.a", "CAMERA", background=True, timestamp=ts(10))]
        return ds.analyze(events)

    def test_text_contains_package_score_and_finding(self):
        out = ds.render_text(self._result())
        self.assertIn("com.example.a", out)
        self.assertIn("Privacy score", out)
        self.assertIn("BACKGROUND_SENSITIVE_ACCESS", out)
        self.assertIn("AUTHORIZED USE ONLY", out)

    def test_json_is_valid(self):
        out = ds.render_json(self._result())
        data = json.loads(out)
        self.assertEqual(data["tool"], "DroidSeeker")
        self.assertEqual(data["apps"]["com.example.a"]["risk"], "High")

    def test_text_clean_app_says_no_findings(self):
        result = ds.analyze([ev("com.example.a", "READ_EXTERNAL_STORAGE",
                                 timestamp=ts(10))])
        self.assertIn("nothing suspicious", ds.render_text(result))


class TestCLI(unittest.TestCase):
    def _run(self, args, input_text=None):
        cmd = [sys.executable,
               os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "droidseeker.py")] + args
        return subprocess.run(cmd, input=input_text, capture_output=True,
                              text=True, timeout=30)

    def test_cli_logcat_fixture_text(self):
        r = self._run(["-i", os.path.join(FIXTURES, "sample_logcat.txt")])
        self.assertEqual(r.returncode, 0)
        self.assertIn("com.example.flashlight", r.stdout)
        self.assertIn("BACKGROUND_SENSITIVE_ACCESS", r.stdout)

    def test_cli_json_output(self):
        r = self._run(["-i", os.path.join(FIXTURES, "sample_events.json"),
                       "--format-json"])
        self.assertEqual(r.returncode, 0)
        data = json.loads(r.stdout)
        self.assertIn("com.example.flashlight", data["apps"])

    def test_cli_ci_exits_2_on_high(self):
        r = self._run(["-i", os.path.join(FIXTURES, "sample_logcat.txt"), "--ci"])
        self.assertEqual(r.returncode, 2)

    def test_cli_ci_exits_0_on_clean(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt",
                                         delete=False) as fh:
            fh.write("10:00:01 com.example.notes READ_EXTERNAL_STORAGE\n")
            path = fh.name
        try:
            r = self._run(["-i", path, "--ci"])
            self.assertEqual(r.returncode, 0)
        finally:
            os.unlink(path)

    def test_cli_stdin(self):
        r = self._run([], input_text="10:00:01 com.example.app CAMERA\n")
        self.assertEqual(r.returncode, 0)
        self.assertIn("com.example.app", r.stdout)

    def test_cli_app_filter(self):
        r = self._run(["-i", os.path.join(FIXTURES, "sample_logcat.txt"),
                       "--app", "com.example.notes"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("com.example.notes", r.stdout)
        self.assertNotIn("com.example.flashlight", r.stdout)

    def test_cli_missing_file(self):
        r = self._run(["-i", "/nonexistent/file.txt"])
        self.assertEqual(r.returncode, 1)

    def test_cli_empty_input(self):
        r = self._run([], input_text="")
        self.assertEqual(r.returncode, 1)

    def test_cli_unrecognised_input(self):
        r = self._run([], input_text="hello world this is not android data\n")
        self.assertEqual(r.returncode, 1)

    def test_cli_output_file(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt",
                                         delete=False) as fh:
            out_path = fh.name
        try:
            r = self._run(["-i", os.path.join(FIXTURES, "sample_network.txt"),
                           "-o", out_path])
            self.assertEqual(r.returncode, 0)
            with open(out_path) as fh:
                self.assertIn("com.example.flashlight", fh.read())
        finally:
            os.unlink(out_path)

    def test_cli_min_score(self):
        r = self._run(["-i", os.path.join(FIXTURES, "sample_logcat.txt"),
                       "--ci", "--min-score", "95"])
        self.assertEqual(r.returncode, 2)

    def test_cli_version(self):
        r = self._run(["--version"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("DroidSeeker", r.stdout)


if __name__ == "__main__":
    unittest.main()
