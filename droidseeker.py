#!/usr/bin/env python3
"""DroidSeeker — Android app activity & privacy monitor (offline analyser).

Original Python implementation inspired by the public concept of Jiumi
(https://github.com/ybblab/Jiumi) — an Android app activity & privacy
monitor that works with no root. DroidSeeker is NOT a copy of Jiumi: it is
a standalone, stdlib-only command-line tool that analyses activity data
the user exports from their OWN device (logcat excerpts, app-ops dumps,
permission lists, network-connection logs, or JSON event exports) and
scores each app's privacy behaviour, flags suspicious behaviour in plain
English, and suggests fixes.

AUTHORIZED USE ONLY — only analyse apps and data from devices you own or
have written permission to test. Never analyse data taken from someone
else's device without their consent.

Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

__version__ = "1.0.0"

DISCLAIMER = (
    "AUTHORIZED USE ONLY: only analyse apps and data from devices you own "
    "or have written permission to test."
)

# ---------------------------------------------------------------------------
# Operation catalogue: Android permission / AppOp -> (category, weight 1-10)
# Weight reflects how sensitive the data is.
# ---------------------------------------------------------------------------
OP_CATALOGUE = {
    # Location
    "ACCESS_FINE_LOCATION": ("location", 9),
    "ACCESS_COARSE_LOCATION": ("location", 7),
    "ACCESS_BACKGROUND_LOCATION": ("location", 10),
    "ACCESS_LOCATION": ("location", 8),
    "LOCATION": ("location", 8),
    # Contacts / identity
    "READ_CONTACTS": ("contacts", 8),
    "WRITE_CONTACTS": ("contacts", 7),
    "GET_ACCOUNTS": ("contacts", 6),
    "READ_PROFILE": ("contacts", 6),
    # SMS / calls
    "READ_SMS": ("sms", 9),
    "SEND_SMS": ("sms", 9),
    "RECEIVE_SMS": ("sms", 8),
    "READ_CALL_LOG": ("call_log", 9),
    "WRITE_CALL_LOG": ("call_log", 8),
    "CALL_PHONE": ("call_log", 7),
    "PROCESS_OUTGOING_CALLS": ("call_log", 7),
    # Microphone / camera
    "RECORD_AUDIO": ("microphone", 9),
    "MICROPHONE": ("microphone", 9),
    "CAMERA": ("camera", 9),
    "TAKE_PICTURE": ("camera", 8),
    # Clipboard / identifiers
    "READ_CLIPBOARD": ("clipboard", 8),
    "CLIPBOARD": ("clipboard", 8),
    "READ_PHONE_STATE": ("device_id", 7),
    "READ_PHONE_NUMBERS": ("device_id", 8),
    "READ_PRIVILEGED_PHONE_STATE": ("device_id", 9),
    "GET_DEVICE_ID": ("device_id", 8),
    "ADVERTISING_ID": ("device_id", 5),
    # Storage / files
    "READ_EXTERNAL_STORAGE": ("storage", 6),
    "WRITE_EXTERNAL_STORAGE": ("storage", 6),
    "READ_MEDIA_IMAGES": ("storage", 7),
    "READ_MEDIA_VIDEO": ("storage", 7),
    "READ_MEDIA_AUDIO": ("storage", 7),
    "MANAGE_EXTERNAL_STORAGE": ("storage", 9),
    # Calendar / sensors / body
    "READ_CALENDAR": ("calendar", 7),
    "BODY_SENSORS": ("body_sensors", 8),
    "ACTIVITY_RECOGNITION": ("body_sensors", 6),
    # Notifications / other
    "POST_NOTIFICATIONS": ("notifications", 3),
    "SYSTEM_ALERT_WINDOW": ("other", 4),
    "REQUEST_INSTALL_PACKAGES": ("other", 6),
    "BIND_ACCESSIBILITY_SERVICE": ("other", 9),
    "BIND_NOTIFICATION_LISTENER_SERVICE": ("notifications", 7),
    "READ_NOTIFICATIONS": ("notifications", 7),
    "QUERY_ALL_PACKAGES": ("other", 6),
    "FOREGROUND_SERVICE": ("other", 2),
    "WAKE_LOCK": ("other", 2),
    "VIBRATE": ("other", 1),
    "INTERNET": ("network", 1),
    "ACCESS_NETWORK_STATE": ("network", 1),
    "ACCESS_WIFI_STATE": ("network", 3),
    "BLUETOOTH_SCAN": ("other", 5),
    "BLUETOOTH_CONNECT": ("other", 4),
    "NEARBY_WIFI_DEVICES": ("location", 6),
    "UWB_RANGING": ("location", 6),
}

# Ops considered "dangerous" (Android dangerous protection level).
DANGEROUS_OPS = {
    "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
    "READ_CONTACTS", "WRITE_CONTACTS", "READ_SMS", "SEND_SMS", "RECEIVE_SMS",
    "READ_CALL_LOG", "WRITE_CALL_LOG", "CALL_PHONE", "RECORD_AUDIO", "CAMERA",
    "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES",
    "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO", "READ_CALENDAR", "BODY_SENSORS",
    "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "POST_NOTIFICATIONS",
    "ACTIVITY_RECOGNITION", "BLUETOOTH_SCAN", "NEARBY_WIFI_DEVICES",
}

SENSITIVE_CATEGORIES = {
    "location", "contacts", "sms", "call_log", "microphone", "camera",
    "clipboard", "device_id", "calendar", "body_sensors",
}

# Known tracker / analytics SDK domains (substring match, lower-case).
KNOWN_TRACKERS = {
    "google-analytics.com": "Google Analytics",
    "googletagmanager.com": "Google Tag Manager",
    "doubleclick.net": "Google DoubleClick",
    "googlesyndication.com": "Google AdMob/Syndication",
    "app-measurement.com": "Firebase Analytics",
    "firebaseio.com": "Firebase",
    "crashlytics.com": "Firebase Crashlytics",
    "graph.facebook.com": "Meta/Facebook Graph",
    "facebook.com": "Meta/Facebook",
    "connect.facebook.net": "Meta/Facebook Connect",
    "appsflyer.com": "AppsFlyer",
    "adjust.com": "Adjust",
    "app.adjust.com": "Adjust",
    "branch.io": "Branch",
    "api.branch.io": "Branch",
    "mixpanel.com": "Mixpanel",
    "amplitude.com": "Amplitude",
    "segment.io": "Segment",
    "segment.com": "Segment",
    "flurry.com": "Flurry",
    "appmetrica.yandex": "Yandex AppMetrica",
    "bugsnag.com": "Bugsnag",
    "sentry.io": "Sentry",
    "datadoghq.com": "Datadog RUM",
    "newrelic.com": "New Relic",
    "leanplum.com": "Leanplum/CleverTap",
    "clevertap.com": "CleverTap",
    "onesignal.com": "OneSignal",
    "pushwoosh.com": "Pushwoosh",
    "airship.com": "Airship",
    "kochava.com": "Kochava",
    "singular.net": "Singular",
    "tenjin.com": "Tenjin",
    "ironsrc.com": "ironSource",
    "unity3d.com": "Unity Analytics",
    "applovin.com": "AppLovin",
    "mopub.com": "MoPub",
    "inmobi.com": "InMobi",
    "chartboost.com": "Chartboost",
    "vungle.com": "Vungle/Liftoff",
    "tapjoy.com": "TapJoy",
    "supersonicads.com": "Supersonic/IronSource",
    "yandex.ru": "Yandex",
    "baidu.com": "Baidu",
    "umeng.com": "Umeng",
    "umengcloud.com": "Umeng",
    "qq.com": "Tencent",
    "alicdn.com": "Alibaba",
    "aliyuncs.com": "Alibaba Cloud",
    "tiktokv.com": "TikTok",
    "byteoversea.com": "ByteDance",
    "snapchat.com": "Snap",
    "twitter.com": "X/Twitter",
    "linkedin.com": "LinkedIn",
    "hotjar.com": "Hotjar",
    "fullstory.com": "FullStory",
    "heap.io": "Heap",
    "pendo.io": "Pendo",
    "intercom.io": "Intercom",
    "zendesk.com": "Zendesk",
}

# Scoring deductions per severity.
SEVERITY_DEDUCTION = {"critical": 25, "high": 15, "medium": 8, "low": 3}
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# Thresholds (tunable constants, documented in README).
BURST_WINDOW_SECONDS = 60
BURST_MIN_EVENTS = 10
EXFIL_WINDOW_SECONDS = 60
EXFIL_MIN_BYTES = 1_048_576          # 1 MiB uploaded to one domain
EXFIL_TOTAL_BYTES = 5_242_880        # 5 MiB total upload in the window
MANY_DOMAINS = 10
DENIED_RETRY_MIN = 3
NIGHT_START_HOUR = 0
NIGHT_END_HOUR = 5


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class Event:
    """One normalised activity event from any input format."""
    package: str
    op: str = ""                      # permission / AppOp name, upper-case
    kind: str = "access"              # access | network | permission | denied
    timestamp: datetime | None = None
    background: bool = False
    granted: bool | None = None
    domain: str = ""
    ip: str = ""
    port: int | None = None
    bytes_sent: int = 0
    bytes_received: int = 0
    raw: str = ""

    @property
    def category(self) -> str:
        if self.kind == "network":
            return "network"
        return classify_op(self.op)[0]

    @property
    def weight(self) -> int:
        if self.kind == "network":
            return 0
        return classify_op(self.op)[1]


@dataclass
class Finding:
    severity: str                     # low | medium | high | critical
    code: str
    title: str
    explanation: str
    fix: str
    evidence: str = ""


@dataclass
class AppReport:
    package: str
    score: int = 100
    grade: str = "A"
    risk: str = "Low"
    total_events: int = 0
    background_events: int = 0
    background_ratio: float = 0.0
    sensitive_events: int = 0
    categories: dict = field(default_factory=dict)   # category -> count
    ops: dict = field(default_factory=dict)          # op -> count
    domains: dict = field(default_factory=dict)      # domain -> {count, bytes}
    trackers: list = field(default_factory=list)     # tracker names hit
    declared_permissions: list = field(default_factory=list)
    used_permissions: list = field(default_factory=list)
    undeclared_used: list = field(default_factory=list)
    overdeclared: list = field(default_factory=list)
    denied_ops: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)     # list[Finding]

    def to_dict(self) -> dict:
        return {
            "package": self.package,
            "score": self.score,
            "grade": self.grade,
            "risk": self.risk,
            "total_events": self.total_events,
            "background_events": self.background_events,
            "background_ratio": round(self.background_ratio, 3),
            "sensitive_events": self.sensitive_events,
            "categories": dict(self.categories),
            "ops": dict(self.ops),
            "domains": {d: dict(v) for d, v in self.domains.items()},
            "trackers": list(self.trackers),
            "declared_permissions": list(self.declared_permissions),
            "used_permissions": list(self.used_permissions),
            "undeclared_used": list(self.undeclared_used),
            "overdeclared": list(self.overdeclared),
            "denied_ops": dict(self.denied_ops),
            "findings": [
                {
                    "severity": f.severity,
                    "code": f.code,
                    "title": f.title,
                    "explanation": f.explanation,
                    "fix": f.fix,
                    "evidence": f.evidence,
                }
                for f in self.findings
            ],
        }


def classify_op(op: str) -> tuple[str, int]:
    """Map a permission/AppOp name to (category, sensitivity weight)."""
    if not op:
        return ("other", 0)
    key = op.strip().upper()
    key = re.sub(r"^ANDROID\.PERMISSION\.", "", key)
    key = re.sub(r"^PERMISSION\.", "", key)
    if key in OP_CATALOGUE:
        return OP_CATALOGUE[key]
    # Heuristic fallbacks for ops not in the catalogue.
    if "LOCATION" in key:
        return ("location", 8)
    if "CONTACT" in key or "ACCOUNT" in key:
        return ("contacts", 7)
    if "SMS" in key:
        return ("sms", 8)
    if "CALL" in key:
        return ("call_log", 7)
    if "AUDIO" in key or "MICROPHONE" in key or "RECORD" in key:
        return ("microphone", 8)
    if "CAMERA" in key:
        return ("camera", 8)
    if "CLIPBOARD" in key:
        return ("clipboard", 8)
    if "CALENDAR" in key:
        return ("calendar", 7)
    if "SENSOR" in key:
        return ("body_sensors", 7)
    if "STORAGE" in key or "MEDIA" in key:
        return ("storage", 6)
    if "PHONE" in key or "DEVICE_ID" in key or "IMEI" in key:
        return ("device_id", 7)
    if "NOTIFICATION" in key:
        return ("notifications", 4)
    if "INTERNET" in key or "NETWORK" in key:
        return ("network", 1)
    return ("other", 2)


def parse_timestamp(text: str) -> datetime | None:
    """Parse the timestamp formats commonly seen in logcat / dumps."""
    if not text:
        return None
    text = text.strip()
    # Epoch seconds (10 digits, optionally with decimals).
    if re.fullmatch(r"\d{10}(\.\d+)?", text):
        try:
            return datetime.fromtimestamp(float(text))
        except (ValueError, OSError, OverflowError):
            return None
    formats = [
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%m-%d %H:%M:%S.%f",
        "%m-%d %H:%M:%S",
        "%H:%M:%S.%f",
        "%H:%M:%S",
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(text, fmt)
            if dt.year == 1900:  # time-only or month-day formats
                dt = dt.replace(year=2026)
            return dt
        except ValueError:
            continue
    return None


# ---------------------------------------------------------------------------
# Parsers — each takes raw text and returns a list of Event objects.
# ---------------------------------------------------------------------------

def _normalise_op(raw_op: str) -> str:
    op = raw_op.strip().upper()
    op = re.sub(r"^ANDROID\.PERMISSION\.", "", op)
    op = re.sub(r"^PERMISSION\.", "", op)
    op = op.replace("OP_", "")
    return op


def _is_package(token: str) -> bool:
    """Heuristic: looks like an Android package name (a.b.c, >=2 dots ok)."""
    return bool(re.fullmatch(r"[a-z][a-z0-9_]*(\.[a-z0-9_]+)+", token or ""))


def parse_logcat(text: str) -> list[Event]:
    """Parse logcat-style lines.

    Handles, among others:
      11-28 10:00:01.123  1234  1234 D AppOps: package=com.example.app op=ACCESS_FINE_LOCATION background=true
      2026-11-28 10:00:01 com.example.app ACCESS_FINE_LOCATION background
      10:00:01 com.example.app READ_CONTACTS denied
    """
    events: list[Event] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        low = line.lower()
        ts = None
        m = re.search(
            r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
            r"|\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?"
            r"|\d{2}:\d{2}:\d{2}(?:\.\d+)?)",
            line,
        )
        if m:
            ts = parse_timestamp(m.group(1))
        package = ""
        pm = re.search(r"package\s*=\s*([a-z][a-z0-9_.]+)", line)
        if pm:
            package = pm.group(1)
        else:
            for token in re.split(r"[\s,;=\[\]()]+", line):
                if _is_package(token):
                    package = token
                    break
        if not package:
            continue
        op = ""
        om = re.search(r"\bop\s*=\s*([A-Za-z0-9_.]+)", line)
        if om:
            op = _normalise_op(om.group(1))
        else:
            for token in re.split(r"[\s,;=\[\]()]+", line):
                cand = _normalise_op(token)
                if cand in OP_CATALOGUE or "PERMISSION" in token.upper():
                    op = cand
                    break
            if not op:
                # Any ALL_CAPS token with an underscore is plausibly an op.
                for token in re.split(r"[\s,;=\[\]()]+", line):
                    if re.fullmatch(r"[A-Z][A-Z0-9_]{3,}", token):
                        op = token
                        break
        if not op:
            continue
        if re.search(r"\bbackground\s*=\s*false\b", low):
            background = False
        else:
            background = bool(
                re.search(r"\bbackground\s*=\s*true\b", low)
                or re.search(r"\bbackground\b", low)
                or "bg" in low.split()
            )
        denied = bool(
            re.search(r"\b(denied|reject|refused|not granted)\b", low)
        )
        granted = False if denied else None
        events.append(Event(
            package=package, op=op,
            kind="denied" if denied else "access",
            timestamp=ts, background=background, granted=granted, raw=line.strip(),
        ))
    return events


def parse_appops(text: str) -> list[Event]:
    """Parse `cmd appops get --package <pkg>` / `dumpsys appops` output.

    Example lines:
      ACCESS_FINE_LOCATION: allow; time=+1h2m3s ago; duration=+5s ago
      READ_CONTACTS: ignore; time=+2d ago
      Uid 10123: package com.example.app
    """
    events: list[Event] = []
    current_package = ""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        m = re.match(
            r"([A-Z][A-Z0-9_]+)\s*:\s*(allow|ignore|deny|default|foreground)"
            r"(?:\s*;\s*time=([^;]+))?(?:\s*;\s*duration=([^;]+))?",
            stripped,
        )
        if m:
            op = _normalise_op(m.group(1))
            mode = m.group(2).lower()
            package = current_package
            if not package:
                # Inline package on the same line, e.g. "com.x: ACCESS_...: allow"
                pm2 = re.search(r"([a-z][a-z0-9_.]+)\s*:", stripped)
                if pm2:
                    package = pm2.group(1)
            if not package:
                continue
            denied = mode in ("ignore", "deny")
            events.append(Event(
                package=package, op=op,
                kind="denied" if denied else "access",
                granted=(not denied) if mode in ("allow", "ignore", "deny") else None,
                raw=stripped,
            ))
            continue
        pm = re.search(r"package\s+([a-z][a-z0-9_.]+)", stripped)
        if pm:
            current_package = pm.group(1)
    return events


def parse_permissions(text: str) -> list[Event]:
    """Parse permission lists (`dumpsys package`, `pm list permissions`, etc).

    Example lines:
      android.permission.ACCESS_FINE_LOCATION: granted=true
      com.example.app: ACCESS_FINE_LOCATION granted
      requested permissions:
        android.permission.READ_CONTACTS
      install permissions:
        android.permission.INTERNET: granted=true
    """
    events: list[Event] = []
    current_package = ""
    in_requested = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        low = stripped.lower()
        if low.startswith("requested permissions") or low.startswith("install permissions"):
            in_requested = True
            continue
        if low.startswith("runtime permissions") or low.startswith("install permissions"):
            in_requested = True
            continue
        pkg_m = re.match(r"package\s*[:=]\s*([a-z][a-z0-9_.]+)", stripped)
        if pkg_m:
            current_package = pkg_m.group(1)
            continue
        pkg_m = re.match(
            r"([a-z][a-z0-9_.]+)\s*:\s*(?:android\.permission\.)?[A-Z]", stripped)
        if pkg_m and _is_package(pkg_m.group(1)):
            current_package = pkg_m.group(1)
        # permission: granted=true / granted / denied
        m = re.search(
            r"(?:android\.permission\.)?([A-Z][A-Z0-9_]{3,})"
            r"\s*[:=]?\s*(granted|denied|allow|ignore)?\s*=?\s*(true|false)?",
            stripped,
        )
        if not m:
            continue
        op = _normalise_op(m.group(1))
        if op in ("PERMISSIONS", "PERMISSION"):
            continue
        package = current_package
        if not package:
            pm2 = re.search(r"([a-z][a-z0-9_.]+)", stripped)
            if pm2 and _is_package(pm2.group(1)):
                package = pm2.group(1)
        if not package:
            continue
        granted = None
        if m.group(2) in ("granted", "allow"):
            granted = True
        elif m.group(2) in ("denied", "ignore"):
            granted = False
        elif m.group(3) == "true":
            granted = True
        elif m.group(3) == "false":
            granted = False
        elif in_requested:
            granted = None  # declared/requested, grant state unknown
        events.append(Event(
            package=package, op=op, kind="permission",
            granted=granted, raw=stripped,
        ))
    return events


def parse_network(text: str) -> list[Event]:
    """Parse network-connection logs.

    Example lines:
      10:00:01 com.example.app -> 142.250.1.1:443 tcp sent=2048 recv=8192
      2026-11-28 10:00:01 com.example.app https://tracking.example.net/path 2048 bytes
      com.example.app,analytics.example.com,443,2048
    """
    events: list[Event] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        package = ""
        pm = re.search(r"package\s*=\s*([a-z][a-z0-9_.]+)", line)
        if pm:
            package = pm.group(1)
        else:
            for token in re.split(r"[\s,;=\[\]()]+", line):
                if _is_package(token):
                    package = token
                    break
        if not package:
            continue
        domain = ""
        ip = ""
        dm = re.search(r"https?://([A-Za-z0-9_.\-]+)", line)
        if dm:
            domain = dm.group(1).lower()
        else:
            hm = re.search(r"\b([A-Za-z0-9_.\-]+\.[a-z]{2,})\b", line)
            if hm and not _is_package(hm.group(1)):
                domain = hm.group(1).lower()
            elif hm and hm.group(1).count(".") >= 1 and not re.match(r"^\d", hm.group(1)):
                # A bare hostname that is not a package name.
                if not _is_package(hm.group(1)):
                    domain = hm.group(1).lower()
        ipm = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
        if ipm:
            ip = ipm.group(1)
        if not domain and not ip:
            continue
        # Must look like a network line: arrow, port, bytes, tcp/udp, or URL.
        if not re.search(r"(->|https?://|:\d{2,5}\b|tcp|udp|sent=|recv=|bytes)", line.lower()):
            continue
        port = None
        portm = re.search(
            r"(?:\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9_.\-]+\.[a-z]{2,}):(\d{2,5})\b",
            line)
        if portm:
            port = int(portm.group(1))
        sent = 0
        sm = re.search(r"sent\s*=\s*(\d+)", line.lower())
        if sm:
            sent = int(sm.group(1))
        else:
            bm = re.search(r"(\d+)\s*bytes", line.lower())
            if bm:
                sent = int(bm.group(1))
        recv = 0
        rm = re.search(r"recv\s*=\s*(\d+)", line.lower())
        if rm:
            recv = int(rm.group(1))
        ts = None
        tm = re.search(
            r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
            r"|\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?"
            r"|\d{2}:\d{2}:\d{2}(?:\.\d+)?)",
            line,
        )
        if tm:
            ts = parse_timestamp(tm.group(1))
        background = "background" in line.lower()
        events.append(Event(
            package=package, kind="network", timestamp=ts,
            background=background, domain=domain, ip=ip, port=port,
            bytes_sent=sent, bytes_received=recv, raw=line.strip(),
        ))
    return events


def parse_json_events(text: str) -> list[Event]:
    """Parse a JSON export: a list (or {"events": [...]}) of event objects.

    Object keys: package, op/permission, kind, timestamp, background,
    granted, domain, ip, port, bytes_sent, bytes_received.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    if isinstance(data, dict):
        data = data.get("events") or data.get("data") or []
    if not isinstance(data, list):
        return []
    events: list[Event] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        package = item.get("package") or item.get("app") or ""
        if not package:
            continue
        ts = parse_timestamp(str(item.get("timestamp") or item.get("time") or ""))
        op = _normalise_op(str(item.get("op") or item.get("permission") or ""))
        kind = str(item.get("kind") or item.get("type") or "access").lower()
        if kind not in ("access", "network", "permission", "denied"):
            kind = "access"
        if kind == "access" and item.get("granted") is False:
            kind = "denied"
        events.append(Event(
            package=package, op=op, kind=kind, timestamp=ts,
            background=bool(item.get("background", False)),
            granted=item.get("granted"),
            domain=str(item.get("domain") or "").lower(),
            ip=str(item.get("ip") or ""),
            port=item.get("port"),
            bytes_sent=int(item.get("bytes_sent") or item.get("sent") or 0),
            bytes_received=int(item.get("bytes_received") or item.get("recv") or 0),
            raw=json.dumps(item, sort_keys=True),
        ))
    return events


def detect_format(text: str) -> str:
    """Guess the input format from content. Returns logcat|appops|permissions|network|json."""
    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        try:
            json.loads(stripped)
            return "json"
        except json.JSONDecodeError:
            pass
    low = stripped.lower()
    if re.search(r"^\s*[A-Z][A-Z0-9_]+\s*:\s*(allow|ignore|deny|default|foreground)",
                 stripped, re.M):
        return "appops"
    if re.search(r"->\s*\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", stripped) or re.search(
        r"https?://[a-z0-9.\-]+\.[a-z]{2,}", stripped
    ):
        # Prefer network when most lines look like connections.
        net_lines = sum(
            1 for ln in stripped.splitlines()
            if re.search(r"(->|https?://)", ln)
        )
        if net_lines and net_lines * 2 >= len([ln for ln in stripped.splitlines() if ln.strip()]):
            return "network"
    if re.search(r"android\.permission\.[A-Z_]+", stripped) and re.search(
        r"granted\s*=\s*(true|false)", low
    ):
        return "permissions"
    if re.search(r"requested permissions", low):
        return "permissions"
    return "logcat"


def parse_input(text: str, fmt: str | None = None) -> list[Event]:
    """Parse raw text in the given (or auto-detected) format.

    Mixed files are handled by running every parser and merging, deduping
    identical raw lines.
    """
    fmt = (fmt or "auto").lower()
    if fmt == "auto":
        fmt = detect_format(text)
    parsers = {
        "logcat": parse_logcat,
        "appops": parse_appops,
        "permissions": parse_permissions,
        "network": parse_network,
        "json": parse_json_events,
    }
    if fmt in parsers:
        events = parsers[fmt](text)
        if events:
            return events
        # Fall back to trying every parser on mixed content.
    seen: set[str] = set()
    merged: list[Event] = []
    for parser in (parse_logcat, parse_appops, parse_permissions, parse_network):
        for ev in parser(text):
            key = (ev.package, ev.op, ev.kind, ev.domain, ev.ip, ev.raw)
            if key in seen:
                continue
            seen.add(key)
            merged.append(ev)
    if fmt == "json":
        merged.extend(parse_json_events(text))
    return merged

# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

def identify_tracker(domain: str) -> str:
    """Return the tracker/vendor name for a domain, or '' if unknown."""
    domain = (domain or "").lower().strip()
    if not domain:
        return ""
    for suffix, name in KNOWN_TRACKERS.items():
        if domain == suffix or domain.endswith("." + suffix) or suffix in domain:
            return name
    return ""


def grade_for_score(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def risk_for_score(score: int, has_critical: bool, has_high: bool) -> str:
    if score < 40 or has_critical:
        return "Critical"
    if score < 60 or has_high:
        return "High"
    if score < 85:
        return "Medium"
    return "Low"


def _windowed(events: list[Event], window_seconds: int) -> list[list[Event]]:
    """Group timestamped events into sliding windows of window_seconds."""
    ts_events = sorted(
        (e for e in events if e.timestamp is not None),
        key=lambda e: e.timestamp,
    )
    windows: list[list[Event]] = []
    for i, ev in enumerate(ts_events):
        window = [e for e in ts_events[i:]
                  if (e.timestamp - ev.timestamp) <= timedelta(seconds=window_seconds)]
        windows.append(window)
    return windows


def analyze_app(package: str, events: list[Event]) -> AppReport:
    """Score one app's privacy behaviour and build its findings."""
    report = AppReport(package=package)
    report.total_events = len(events)
    accesses = [e for e in events if e.kind in ("access", "denied")]
    networks = [e for e in events if e.kind == "network"]
    perm_events = [e for e in events if e.kind == "permission"]

    report.background_events = sum(1 for e in events if e.background)
    if events:
        report.background_ratio = report.background_events / len(events)
    report.sensitive_events = sum(
        1 for e in accesses if e.category in SENSITIVE_CATEGORIES
    )
    for e in accesses:
        report.categories[e.category] = report.categories.get(e.category, 0) + 1
        if e.op:
            report.ops[e.op] = report.ops.get(e.op, 0) + 1
    for e in perm_events:
        if e.op:
            report.ops.setdefault(e.op, 0)
    for e in networks:
        key = e.domain or e.ip or "(unknown host)"
        entry = report.domains.setdefault(key, {"count": 0, "bytes_sent": 0, "bytes_received": 0})
        entry["count"] += 1
        entry["bytes_sent"] += e.bytes_sent
        entry["bytes_received"] += e.bytes_received
        tracker = identify_tracker(e.domain)
        if tracker and tracker not in report.trackers:
            report.trackers.append(tracker)

    # Declared vs used permissions.
    declared = sorted({e.op for e in perm_events if e.op})
    used = sorted({e.op for e in accesses if e.op})
    report.declared_permissions = declared
    report.used_permissions = used
    report.undeclared_used = sorted(set(used) - set(declared)) if declared else []
    report.overdeclared = sorted(
        {p for p in declared if p in DANGEROUS_OPS} - set(used)
    ) if declared else []
    for e in accesses:
        if e.kind == "denied" and e.op:
            report.denied_ops[e.op] = report.denied_ops.get(e.op, 0) + 1

    findings: list[Finding] = []

    def add(severity, code, title, explanation, fix, evidence=""):
        findings.append(Finding(severity, code, title, explanation, fix, evidence))

    # 1. Sensitive access in the background.
    bg_sensitive = [e for e in accesses
                    if e.background and e.category in SENSITIVE_CATEGORIES]
    if bg_sensitive:
        cats = sorted({e.category for e in bg_sensitive})
        top = Counter(e.op for e in bg_sensitive).most_common(3)
        add("high", "BACKGROUND_SENSITIVE_ACCESS",
            f"Accessed sensitive data in the background ({len(bg_sensitive)} times)",
            f"This app read {', '.join(cats)} while it was not on screen. "
            "Background access is the classic sign of tracking or data "
            "collection you did not trigger.",
            "Open Settings > Apps > this app > Permissions and remove "
            "background access (set location to 'only while using the app', "
            "revoke microphone/camera/contacts). If you do not need the app, uninstall it.",
            evidence=", ".join(f"{op} x{n}" for op, n in top))
    # Foreground sensitive access (lower severity, still worth noting).
    fg_sensitive = [e for e in accesses
                    if not e.background and e.category in SENSITIVE_CATEGORIES]
    if fg_sensitive and not bg_sensitive:
        cats = sorted({e.category for e in fg_sensitive})
        add("low", "FOREGROUND_SENSITIVE_ACCESS",
            f"Accessed sensitive data while in use ({len(fg_sensitive)} times)",
            f"This app read {', '.join(cats)} while you were using it. "
            "That can be normal for its features, but check it really needs it.",
            "Check each permission against what the app does for you; revoke "
            "anything it does not need to work.")

    # 2. Clipboard reads — especially in background.
    clip = [e for e in accesses if e.category == "clipboard"]
    if clip:
        if any(e.background for e in clip):
            add("high", "CLIPBOARD_READ_BACKGROUND",
                f"Read the clipboard in the background ({len(clip)} times)",
                "The clipboard can hold passwords, one-time codes and copied "
                "text. Reading it in the background is a strong privacy red flag.",
                "Revoke clipboard access if your Android version allows it, "
                "avoid copying passwords, and consider uninstalling the app.")
        else:
            add("medium", "CLIPBOARD_READ",
                f"Read the clipboard ({len(clip)} times)",
                "The app read your clipboard. That can include passwords or "
                "codes you copied.",
                "Avoid copying sensitive text while this app is installed; "
                "check whether the app really needs clipboard access.")

    # 3. Denied-then-retried: permission refused, app kept trying.
    for op, count in sorted(report.denied_ops.items()):
        if count >= DENIED_RETRY_MIN:
            add("high", "DENIED_PERMISSION_RETRY",
                f"Kept requesting {op} after it was denied ({count} times)",
                f"You (or the system) denied {op}, but the app kept asking "
                "for it. Persistent re-requests after a denial are a "
                "pressure tactic and a sign the app wants data you refused.",
                "Leave the permission denied, and in Settings > Apps turn off "
                "'ask every time' behaviour by choosing 'Don't allow'. "
                "Consider uninstalling if it keeps nagging.")
        elif count >= 1:
            add("low", "DENIED_PERMISSION",
                f"Was denied {op} ({count} time{'s' if count > 1 else ''})",
                f"Access to {op} was refused.",
                "No action needed — the denial is working. Leave it denied.")

    # 4. Used-but-not-declared permissions.
    for op in report.undeclared_used:
        cat, _ = classify_op(op)
        add("high", "UNDECLARED_PERMISSION_USE",
            f"Used {op} without declaring it",
            f"The app accessed {cat} data via {op}, but that permission does "
            "not appear in its declared permission list. Access outside the "
            "declared list can mean a hidden SDK or an unexpected code path.",
            "Check the app's Play Store listing and permission list, update "
            "the app, and revoke the permission. If it persists, uninstall "
            "and report it.")

    # 5. Over-declared dangerous permissions.
    if report.overdeclared:
        add("low", "OVERDECLARED_PERMISSIONS",
            f"Declares {len(report.overdeclared)} dangerous permission(s) it never used",
            "The app asks for dangerous permissions ("
            + ", ".join(report.overdeclared)
            + ") it never actually used in this data. Over-broad requests "
            "increase the damage if the app is ever compromised.",
            "Decline those permissions at install or in Settings > Apps > "
            "Permissions; only grant what a feature you use needs.")

    # 6. Trackers contacted.
    if len(report.trackers) >= 3:
        add("high", "MANY_TRACKERS",
            f"Contacted {len(report.trackers)} different trackers",
            "The app sent data to many analytics/advertising SDKs: "
            + ", ".join(report.trackers)
            + ". Each one can build a profile of you.",
            "Block trackers with a DNS filter (e.g. a private DNS provider "
            "that blocks tracking domains), revoke the app's network access "
            "if you do not need it online, or switch to an alternative app.")
    elif report.trackers:
        add("medium", "TRACKER_CONTACT",
            f"Contacted tracker(s): {', '.join(report.trackers)}",
            "The app connected to known tracking/analytics services. "
            "That usually means usage data or an advertising ID is shared.",
            "Use a tracker-blocking private DNS, or restrict the app's "
            "background data in Settings > Apps > Mobile data & Wi-Fi.")

    # 7. Many distinct domains.
    if len(report.domains) >= MANY_DOMAINS:
        add("medium", "MANY_DOMAINS",
            f"Connected to {len(report.domains)} different hosts",
            "The app talked to a large number of different servers. A wide "
            "spread of hosts is typical of apps bundled with many SDKs.",
            "Review the domain list in this report; block unknown tracking "
            "hosts with private DNS.")

    # 8. Exfiltration hints: sensitive access closely followed by upload.
    ts_access = [e for e in accesses
                 if e.timestamp is not None and e.category in SENSITIVE_CATEGORIES]
    ts_net = [e for e in networks if e.timestamp is not None]
    exfil_hits = 0
    for acc in ts_access:
        for net in ts_net:
            delta = (net.timestamp - acc.timestamp).total_seconds()
            if 0 <= delta <= EXFIL_WINDOW_SECONDS and net.bytes_sent > 0:
                exfil_hits += 1
                break
    if exfil_hits:
        add("high", "POSSIBLE_EXFILTRATION",
            f"Sensitive data read shortly before network upload ({exfil_hits} times)",
            "The app read sensitive data (location, contacts, SMS, audio or "
            "similar) and then uploaded data to a server within "
            f"{EXFIL_WINDOW_SECONDS} seconds. That pattern matches data "
            "leaving the device right after it was collected.",
            "Turn off the app's background data and the sensitive permission, "
            "check which server it contacted, and uninstall it if you cannot "
            "explain the upload.")
    # Large uploads.
    total_sent = sum(e.bytes_sent for e in networks)
    per_domain_sent = {
        d: v["bytes_sent"] for d, v in report.domains.items()
    }
    big_domain = {d: b for d, b in per_domain_sent.items() if b >= EXFIL_MIN_BYTES}
    if big_domain:
        worst = max(big_domain.items(), key=lambda kv: kv[1])
        add("medium", "LARGE_UPLOAD",
            f"Uploaded {worst[1] / 1_048_576:.1f} MB to {worst[0]}",
            "A large upload to a single server is worth checking — it could "
            "be a backup or sync, or it could be collected data leaving.",
            "Check whether you triggered a backup/sync; if not, revoke "
            "background data for the app.")
    elif total_sent >= EXFIL_TOTAL_BYTES:
        add("low", "LARGE_TOTAL_UPLOAD",
            f"Uploaded {total_sent / 1_048_576:.1f} MB in total",
            "Total uploads in this data are large. Usually sync/backup, but "
            "worth a glance.",
            "Confirm a backup or sync explains the volume.")

    # 9. Burst: many sensitive accesses in a short window.
    burst_found = False
    for window in _windowed(
        [e for e in accesses if e.category in SENSITIVE_CATEGORIES],
        BURST_WINDOW_SECONDS,
    ):
        if len(window) >= BURST_MIN_EVENTS:
            burst_found = True
            add("high", "BURST_ACCESS",
                f"{len(window)} sensitive accesses within {BURST_WINDOW_SECONDS}s",
                "The app hammered sensitive data many times in under a minute. "
                "Repeated rapid reads look like bulk collection, not a user "
                "action — a normal tap reads location or contacts once.",
                "Revoke the permission involved and restrict background "
                "activity for the app in Settings > Battery.")
            break

    # 10. Night-time background activity.
    night = [e for e in accesses
             if e.background and e.timestamp is not None
             and e.category in SENSITIVE_CATEGORIES
             and (NIGHT_START_HOUR <= e.timestamp.hour < NIGHT_END_HOUR)]
    if night:
        add("medium", "NIGHT_BACKGROUND_ACTIVITY",
            f"Sensitive background access between 00:00–05:00 ({len(night)} times)",
            "The app read sensitive data in the middle of the night while "
            "you were not using the phone. Night-time background collection "
            "is a hallmark of tracking.",
            "Turn off background activity for the app (Settings > Apps > "
            "Battery > Restricted) and revoke the permission.")

    # 11. Background-heavy app.
    if events and report.background_ratio > 0.5 and report.total_events >= 5:
        add("medium", "BACKGROUND_HEAVY",
            f"{report.background_ratio:.0%} of activity happened in the background",
            "Most of this app's recorded activity happened while it was not "
            "on screen. Legitimate apps (music, messaging) do this; many "
            "others do it only to collect data.",
            "If the app has no reason to run in the background, restrict it "
            "in Settings > Apps > Battery.")

    # 12. Device identifier access.
    ident = [e for e in accesses if e.category == "device_id"]
    if ident:
        add("medium", "DEVICE_IDENTIFIER_ACCESS",
            f"Read device identifiers ({len(ident)} times)",
            "The app read phone/device identifiers, which can be used to "
            "track this exact device across apps and reinstalls.",
            "Deny phone-state permission where possible; Android 10+ limits "
            "identifier access, so keep the OS updated.")

    report.findings = sorted(
        findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.code)
    )

    # Score: start at 100, deduct per finding (worst finding dominates the cap).
    score = 100
    for f in findings:
        score -= SEVERITY_DEDUCTION[f.severity]
    report.score = max(0, score)
    report.grade = grade_for_score(report.score)
    has_critical = any(f.severity == "critical" for f in findings)
    has_high = any(f.severity == "high" for f in findings)
    report.risk = risk_for_score(report.score, has_critical, has_high)
    return report


def analyze(events: list[Event]) -> dict:
    """Analyse all events; returns {"apps": {pkg: AppReport}, "summary": ...}."""
    by_app: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        by_app[ev.package].append(ev)
    apps = {pkg: analyze_app(pkg, evs) for pkg, evs in sorted(by_app.items())}
    severities = Counter()
    for rep in apps.values():
        for f in rep.findings:
            severities[f.severity] += 1
    worst_risk = "Low"
    rank = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
    for rep in apps.values():
        if rank[rep.risk] > rank[worst_risk]:
            worst_risk = rep.risk
    summary = {
        "apps_analysed": len(apps),
        "total_events": len(events),
        "worst_risk": worst_risk,
        "findings_by_severity": {
            sev: severities.get(sev, 0)
            for sev in ("critical", "high", "medium", "low")
        },
        "total_findings": sum(severities.values()),
    }
    return {"apps": apps, "summary": summary}


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def render_text(result: dict) -> str:
    lines: list[str] = []
    summary = result["summary"]
    lines.append("DroidSeeker — Android app activity & privacy report")
    lines.append("=" * 58)
    lines.append(DISCLAIMER)
    lines.append("")
    lines.append(
        f"Apps analysed: {summary['apps_analysed']}  |  "
        f"Events: {summary['total_events']}  |  "
        f"Findings: {summary['total_findings']} "
        f"(critical {summary['findings_by_severity']['critical']}, "
        f"high {summary['findings_by_severity']['high']}, "
        f"medium {summary['findings_by_severity']['medium']}, "
        f"low {summary['findings_by_severity']['low']})  |  "
        f"Worst risk: {summary['worst_risk']}"
    )
    lines.append("")
    for pkg, rep in result["apps"].items():
        lines.append(f"## {pkg}")
        lines.append(
            f"Privacy score: {rep.score}/100 (grade {rep.grade})  |  "
            f"Risk: {rep.risk}  |  Events: {rep.total_events}  |  "
            f"Background: {rep.background_events} ({rep.background_ratio:.0%})  |  "
            f"Sensitive accesses: {rep.sensitive_events}"
        )
        if rep.categories:
            lines.append("Categories: " + ", ".join(
                f"{c} x{n}" for c, n in sorted(
                    rep.categories.items(), key=lambda kv: -kv[1])
            ))
        if rep.trackers:
            lines.append("Trackers: " + ", ".join(rep.trackers))
        if rep.domains:
            top_domains = sorted(
                rep.domains.items(), key=lambda kv: -kv[1]["count"]
            )[:5]
            lines.append("Top hosts: " + ", ".join(
                f"{d} (x{v['count']})" for d, v in top_domains
            ))
        if rep.undeclared_used:
            lines.append("Used but NOT declared: " + ", ".join(rep.undeclared_used))
        if rep.overdeclared:
            lines.append("Declared but never used: " + ", ".join(rep.overdeclared))
        if not rep.findings:
            lines.append("Findings: none — nothing suspicious in this data.")
        else:
            lines.append("Findings:")
            for f in rep.findings:
                lines.append(f"  [{f.severity.upper()}] {f.code}: {f.title}")
                lines.append(f"    Why: {f.explanation}")
                lines.append(f"    Fix: {f.fix}")
                if f.evidence:
                    lines.append(f"    Evidence: {f.evidence}")
        lines.append("")
    return "\n".join(lines)


def render_json(result: dict) -> str:
    payload = {
        "tool": "DroidSeeker",
        "version": __version__,
        "disclaimer": DISCLAIMER,
        "summary": result["summary"],
        "apps": {pkg: rep.to_dict() for pkg, rep in result["apps"].items()},
    }
    return json.dumps(payload, indent=2, sort_keys=True)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="droidseeker",
        description="Android app activity & privacy monitor — analyse logcat, "
                    "app-ops, permission and network data from your own device.",
        epilog=DISCLAIMER,
    )
    p.add_argument("--version", action="version", version=f"DroidSeeker {__version__}")
    p.add_argument("-i", "--input", dest="input", default=None,
                   help="Input file (logcat / app-ops / permissions / network / JSON). "
                        "Reads stdin when omitted.")
    p.add_argument("-f", "--format", dest="format", default="auto",
                   choices=["auto", "logcat", "appops", "permissions", "network", "json"],
                   help="Input format (default: auto-detect).")
    p.add_argument("--format-json", "--json", dest="json_out", action="store_true",
                   help="Output JSON instead of text.")
    p.add_argument("-o", "--output", dest="output", default=None,
                   help="Write the report to this file instead of stdout.")
    p.add_argument("--app", dest="app", default=None,
                   help="Only report on this package name.")
    p.add_argument("--ci", action="store_true",
                   help="CI mode: exit 2 if any app is High or Critical risk, else 0.")
    p.add_argument("--min-score", dest="min_score", type=int, default=None,
                   help="With --ci, also exit 2 if any app scores below this value.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.input:
        try:
            with open(args.input, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            print(f"droidseeker: cannot read {args.input}: {exc}", file=sys.stderr)
            return 1
    else:
        text = sys.stdin.read()
    if not text.strip():
        print("droidseeker: no input data (pass a file with -i or pipe data to stdin).",
              file=sys.stderr)
        return 1
    events = parse_input(text, args.format)
    if not events:
        print("droidseeker: no recognisable events found in input. "
              "Check the format (try --format logcat|appops|permissions|network|json).",
              file=sys.stderr)
        return 1
    if args.app:
        events = [e for e in events if e.package == args.app]
        if not events:
            print(f"droidseeker: no events for package {args.app}.", file=sys.stderr)
            return 1
    result = analyze(events)
    output = render_json(result) if args.json_out else render_text(result)
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(output + "\n")
        except OSError as exc:
            print(f"droidseeker: cannot write {args.output}: {exc}", file=sys.stderr)
            return 1
    else:
        print(output)
    if args.ci:
        rank = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
        worst = max((rank[r.risk] for r in result["apps"].values()), default=0)
        if worst >= 2:
            return 2
        if args.min_score is not None:
            if any(r.score < args.min_score for r in result["apps"].values()):
                return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
