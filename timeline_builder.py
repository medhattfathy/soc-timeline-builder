#!/usr/bin/env python3
"""Multi-Artifact DFIR Timeline Builder v2 — zero-dependency CLI tool.

Merges CSV/JSON/JSONL exports and raw Web Server logs (IIS W3C, Apache/Nginx)
from win-live-triage, MDE/Sentinel (KQL), CrowdStrike Falcon (Event Search),
FortiSIEM, and EZTools/KAPE into one normalized UTC timeline with:
  - timeline.csv       (Timeline Explorer / Excel)
  - timeline.jsonl     (scripting / jq / SIEM re-ingest)
  - timeline.html      (interactive dark-mode viewer + histogram + UTC/local toggle + CSV export)
  - summary.md         (ready-to-paste incident summary & top findings)
  - iocs.csv / .json   (extracted public IPs, URLs, domains, SHA-256 hashes, defanged!)

Author : Medhat Fathy (medhattfathy)
License: MIT
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import html
import ipaddress
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

TIMESTAMP_CANDIDATES = (
    "TimeUtc",
    "CreationUtc",
    "ModifiedUtc",
    "CreatedUtc",
    "Timestamp",
    "TimeGenerated",
    "_time",
    "TimeCreated",
    "EventTime",
    "eventTime",
    "phRecvTime",
    "SourceCreated",
    "SourceModified",
    "LastModified",
    "LastRun",
    "Executed",
    "CreatedOn",
    "LastWriteTime",
    "VisitTime",
    "StartTime",
)

HOST_KEYS = ("DeviceName", "ComputerName", "HostName", "hostName", "Host", "Computer", "reptDevName")
USER_KEYS = ("AccountName", "UserName", "User", "user", "UserPrincipalName", "RequestAccountName", "TargetUser")

SUSPICIOUS_RE = re.compile(
    r"(?i)(-enc\b|-encodedcommand|-w\s+hidden|frombase64string|downloadstring|\biex\b|\birm\b|"
    r"lsass|minidump|comsvcs|procdump|ntds\.dit|vssadmin.*delete|wevtutil.*\bcl\b|"
    r"clear-eventlog|disablerealtimemonitoring|add-mppreference|rclone|sharphound|"
    r"mshta|regsvr32|certutil.*urlcache|bitsadmin.*/transfer|wscript|cscript|"
    r"sqlmap|nikto|\.\./\.\./|union\+select|cmd\.exe|whoami|powershell)"
)
HIGH_EVENT_IDS = {"1102", "104", "1116", "5001", "7045", "4698", "4720", "4732"}

# High-level parent tactic heuristics
TACTIC_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("initial-access", re.compile(r"(?i)(browser-history|browser-download|motw|zoneid=3|phish|verify-|sqlmap|union\+select|\.\./)")),
    ("command-and-control", re.compile(r"(?i)(beacon|dns.*tunnel|connectionsuccess|networkconnectip4|public.*tcp)")),
    ("execution", re.compile(r"(?i)(powershell|pwsh|cmd\.exe|mshta|wscript|cscript|rundll32|regsvr32|wmic|ProcessStart)")),
    ("persistence", re.compile(r"(?i)(4698|7045|ScheduledTask|RunOnce|CurrentVersion\\Run|Startup|authorized_keys|crontab|WmiEvent|InboxRule)")),
    ("credential-access", re.compile(r"(?i)(lsass|minidump|procdump|comsvcs|ntds\.dit|sekurlsa|mfa|password.*spray|reg\.exe.*save)")),
    ("defense-evasion", re.compile(r"(?i)(1102|104|5001|wevtutil.*\bcl\b|clear-eventlog|disablerealtimemonitoring|add-mppreference|amsi|timestomp)")),
    ("discovery", re.compile(r"(?i)(whoami|nltest|dsquery|sharphound|bloodhound|domain admins|net\.exe.*group)")),
    ("lateral-movement", re.compile(r"(?i)(psexec|sc\.exe.*create|winrm|5985|3389|445|admin\$)")),
    ("exfiltration", re.compile(r"(?i)(rclone|megacmd|winscp|filezilla|7z\.exe.*a |rar\.exe.*a |mass.*download|sentbytes)")),
    ("impact", re.compile(r"(?i)(vssadmin.*delete|wbadmin.*delete|bcdedit.*recoveryenabled|1116|ransom|encrypt)")),
]

DT_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y/%m/%d %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y %I:%M:%S %p",
    "%d/%m/%Y %H:%M:%S",
    "%d/%b/%Y:%H:%M:%S %z",
)

APACHE_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<uri>\S+)\s+(?P<proto>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL_RE = re.compile(r"https?://[^\s\"'|<>]+", re.IGNORECASE)
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
DOMAIN_FROM_URL_RE = re.compile(r"https?://([^/:?#\s]+)", re.IGNORECASE)

IGNORED_NON_TIMELINE_FILES = {
    "manifest.json",
    "hashes.csv",
    "system_info.json",
    "proxy_settings.json",
    "timeline.csv",
    "timeline.jsonl",
    "iocs.csv",
    "iocs.json",
}


def defang(value: str) -> str:
    return (
        value.replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
    )


def parse_timestamp(raw: Any) -> dt.datetime | None:
    """Parse ISO, slash-date, Apache CLF, or Unix epoch strings into aware UTC datetime."""
    if raw is None:
        return None
    text = str(raw).strip()
    if not text or text.lower() in {"null", "none", "nan", "-"}:
        return None

    if re.fullmatch(r"\d{10}(\.\d+)?", text):
        try:
            return dt.datetime.fromtimestamp(float(text), tz=dt.timezone.utc)
        except (OSError, ValueError):
            return None
    if re.fullmatch(r"\d{13}", text):
        try:
            return dt.datetime.fromtimestamp(int(text) / 1000.0, tz=dt.timezone.utc)
        except (OSError, ValueError):
            return None

    iso_candidate = text.replace("Z", "+00:00") if text.endswith("Z") else text
    iso_candidate = re.sub(r"(\.\d{6})\d+", r"\1", iso_candidate)
    try:
        parsed = dt.datetime.fromisoformat(iso_candidate)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        pass

    for fmt in DT_FORMATS:
        try:
            parsed = dt.datetime.strptime(text, fmt)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            return parsed.astimezone(dt.timezone.utc)
        except ValueError:
            continue
    return None


def fmt_utc(value: dt.datetime) -> str:
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03d}Z"


def _first_present(row: dict[str, Any], keys: Iterable[str]) -> str:
    for key in keys:
        val = row.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()
    return ""


def _infer_tactic(source: str, event_type: str, summary: str, detail: str) -> str:
    hay = f"{source} {event_type} {summary} {detail}"
    for tactic, pat in TACTIC_PATTERNS:
        if pat.search(hay):
            return tactic
    return "general"


def _infer_severity(summary: str, detail: str, row: dict[str, Any]) -> str:
    flag = str(row.get("Flags") or row.get("Flag") or "").strip()
    event_id = str(row.get("EventId") or row.get("EventID") or "").strip()
    combined = f"{flag} {summary} {detail}"
    if event_id in {"1102", "104", "1116", "5001"}:
        return "HIGH"
    if "SuspiciousParentChild" in flag or re.search(
        r"(?i)(lsass|minidump|ntds\.dit|vssadmin.*delete|wevtutil.*\bcl\b|disablerealtimemonitoring|sqlmap|\.\./\.\./)",
        combined,
    ):
        return "HIGH"
    if event_id in HIGH_EVENT_IDS or "Review" in flag or "SuspiciousCmdFlags" in flag or SUSPICIOUS_RE.search(combined):
        return "MEDIUM"
    return "INFO"


def _is_public_ipv4(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text)
        return isinstance(ip, ipaddress.IPv4Address) and ip.is_global
    except ValueError:
        return False


def detect_source(file_path: Path, headers: set[str]) -> str:
    name = file_path.name.lower()
    mapping = {
        "processes.csv": "triage:process",
        "browser_history.csv": "triage:browser-history",
        "browser_downloads.csv": "triage:browser-download",
        "recent_files.csv": "triage:recent-file",
        "events_highlights.csv": "triage:eventlog",
        "persistence_startup.csv": "triage:startup",
        "prefetch_listing.csv": "triage:prefetch",
        "web_logs_inventory.csv": "triage:weblog-inv",
        "ps_history.csv": "triage:ps-history",
        "network_connections.csv": "triage:network",
    }
    if name in mapping:
        return mapping[name]
    if "event_simpleName" in headers or ("ComputerName" in headers and "_time" in headers):
        return "crowdstrike"
    if ("DeviceName" in headers and "Timestamp" in headers) or "TimeGenerated" in headers:
        return "mde"
    if "phEventCategory" in headers or ("eventType" in headers and "hostName" in headers):
        return "fortisiem"
    return f"generic:{file_path.stem}"


def make_event(
    ts: dt.datetime,
    source: str,
    ev_type: str,
    host: str,
    user: str,
    severity: str,
    summary: str,
    detail: str,
    source_file: str,
) -> dict[str, str]:
    if len(detail) > 650:
        detail = detail[:650] + "..."
    return {
        "TimeUtc": fmt_utc(ts),
        "Severity": severity,
        "Tactic": _infer_tactic(source, ev_type, summary, detail),
        "Source": source,
        "EventType": ev_type,
        "Host": host,
        "User": user,
        "Summary": summary,
        "Detail": detail,
        "SourceFile": source_file,
    }


def normalize_row(source: str, file_path: Path, row: dict[str, Any]) -> list[dict[str, str]]:
    ts_entries: list[tuple[str, dt.datetime]] = []
    if source.startswith("triage:") or source in {"mde", "crowdstrike", "fortisiem"}:
        for col in TIMESTAMP_CANDIDATES:
            if col in row:
                dt_val = parse_timestamp(row.get(col))
                if dt_val is not None:
                    ts_entries.append((col, dt_val))
                    break
    else:
        for col in TIMESTAMP_CANDIDATES:
            if col in row:
                dt_val = parse_timestamp(row.get(col))
                if dt_val is not None:
                    ts_entries.append((col, dt_val))
        if not ts_entries:
            for col, val in row.items():
                if any(tok in col.lower() for tok in ("time", "date")):
                    dt_val = parse_timestamp(val)
                    if dt_val is not None:
                        ts_entries.append((col, dt_val))

    if not ts_entries:
        return []

    host = _first_present(row, HOST_KEYS)
    user = _first_present(row, USER_KEYS)

    if source == "triage:process":
        ev_type = "ProcessStart"
        summary = f"{row.get('ParentName', '')} -> {row.get('Name', '')} (PID {row.get('PID', '')})".strip()
        detail = f"Cmd={row.get('CommandLine', '')} | Path={row.get('Path', '')} | Sig={row.get('SigStatus', '')} | Flags={row.get('Flags', '')}"
    elif source == "triage:browser-history":
        ev_type = f"BrowserVisit ({row.get('Browser', '')})"
        summary = str(row.get("Title") or row.get("Url") or "")[:160]
        detail = f"Url={row.get('Url', '')} | Visits={row.get('VisitCount', '')} | Profile={row.get('Profile', '')}"
    elif source == "triage:browser-download":
        ev_type = f"BrowserDownload ({row.get('Browser', '')})"
        summary = str(row.get("TargetPath") or row.get("SourceUrl") or "")[:160]
        detail = f"SourceUrl={row.get('SourceUrl', '')} | Bytes={row.get('Bytes', '')} | Mime={row.get('MimeType', '')}"
    elif source == "triage:recent-file":
        ev_type = "FileActivity"
        summary = str(row.get("FullPath") or "")[:160]
        detail = f"Size={row.get('SizeBytes', '')} | Sig={row.get('SigStatus', '')} | MotW={row.get('MotW', '')}"
    elif source == "triage:eventlog":
        ev_type = f"{row.get('LogName', 'EventLog')}:{row.get('EventId', '')}"
        summary = f"EID {row.get('EventId', '')} ({row.get('Provider', '')})"
        detail = str(row.get("Message") or "")
    elif source == "triage:prefetch":
        ev_type = "Prefetch"
        summary = str(row.get("FileName") or "")
        detail = f"Size={row.get('SizeBytes', '')} | Created={row.get('CreatedUtc', '')}"
    elif source == "triage:startup":
        ev_type = "StartupItem"
        summary = str(row.get("FullPath") or row.get("FileName") or "")
        detail = f"Sig={row.get('SigStatus', '')} | SHA256={row.get('SHA256', '')}"
    elif source == "triage:weblog-inv":
        ev_type = f"WebLog ({row.get('ServerType', '')})"
        summary = str(row.get("SourcePath") or "")
        detail = f"Status={row.get('Collected', '')} | Size={row.get('SizeBytes', '')} | Note={row.get('Note', '')}"
    elif source == "mde":
        ev_type = str(row.get("ActionType") or row.get("FileName") or "MDE")
        summary = " | ".join(
            part for part in (
                str(row.get("InitiatingProcessFileName") or ""),
                str(row.get("FileName") or ""),
                str(row.get("RemoteUrl") or row.get("RemoteIP") or ""),
            ) if part
        ) or ev_type
        detail = str(row.get("ProcessCommandLine") or row.get("AdditionalFields") or json.dumps(row, ensure_ascii=False))
    elif source == "crowdstrike":
        ev_type = str(row.get("event_simpleName") or "Falcon")
        summary = " | ".join(
            part for part in (
                str(row.get("ParentBaseFileName") or ""),
                str(row.get("ImageFileName") or row.get("DomainName") or row.get("RemoteAddressIP4") or ""),
            ) if part
        ) or ev_type
        detail = str(row.get("CommandLine") or row.get("TaskExecCommand") or json.dumps(row, ensure_ascii=False))
    elif source == "fortisiem":
        ev_type = str(row.get("eventType") or "FortiSIEM")
        summary = str(row.get("cmdLine") or row.get("procName") or ev_type)[:160]
        detail = str(row.get("rawEventMsg") or json.dumps(row, ensure_ascii=False))
    else:
        ev_type = file_path.stem
        compact = [f"{k}={v}" for k, v in row.items() if v is not None and str(v).strip()][:5]
        summary = " | ".join(compact)[:160]
        detail = " | ".join(f"{k}={v}" for k, v in row.items() if v is not None and str(v).strip())

    severity = _infer_severity(summary, detail, row)
    events: list[dict[str, str]] = []
    for col, ts in ts_entries:
        label_type = ev_type if len(ts_entries) == 1 else f"{ev_type}[{col}]"
        events.append(make_event(ts, source, label_type, host, user, severity, summary, detail, file_path.name))
    return events


def parse_web_log_file(path: Path) -> list[dict[str, str]]:
    """Parse IIS W3C (.log) and Apache/Nginx access logs into timeline events."""
    events: list[dict[str, str]] = []
    lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    iis_fields: list[str] = []

    for line in lines:
        s = line.strip()
        if not s:
            continue
        if s.startswith("#Fields:"):
            iis_fields = s.removeprefix("#Fields:").strip().split()
            continue
        if s.startswith("#"):
            continue

        # IIS W3C row
        if iis_fields:
            parts = s.split()
            if len(parts) != len(iis_fields):
                continue
            rec = dict(zip(iis_fields, parts))
            ts = parse_timestamp(f"{rec.get('date', '')} {rec.get('time', '')}")
            if not ts:
                continue
            method = rec.get("cs-method", "")
            uri = rec.get("cs-uri-stem", "")
            query = rec.get("cs-uri-query", "")
            full_uri = f"{uri}?{query}" if query and query != "-" else uri
            status = rec.get("sc-status", "")
            client_ip = rec.get("c-ip", "")
            ua = rec.get("cs(User-Agent)", "")
            summary = f"{method} {full_uri} -> {status}"[:160]
            detail = f"ClientIP={client_ip} | UA={ua} | Server={rec.get('s-ip', '')}"
            sev = _infer_severity(summary, detail, {})
            if sev == "INFO" and status.startswith("5"):
                sev = "MEDIUM"
            raw_user = rec.get("cs-username", "")
            user = "" if raw_user == "-" else raw_user
            events.append(make_event(ts, "weblog:iis", f"HTTP {status}", rec.get("s-ip", ""), user, sev, summary, detail, path.name))
            continue

        # Apache / Nginx Combined or Common log
        m = APACHE_LOG_RE.match(s)
        if m:
            ts = parse_timestamp(m.group("time"))
            if not ts:
                continue
            ip = m.group("ip")
            user = "" if m.group("user") == "-" else m.group("user")
            method = m.group("method")
            uri = m.group("uri")
            status = m.group("status")
            ua = m.group("ua") or ""
            ref = m.group("ref") or ""
            summary = f"{method} {uri} -> {status}"[:160]
            detail = f"ClientIP={ip} | Bytes={m.group('bytes')} | Ref={ref} | UA={ua}"
            sev = _infer_severity(summary, detail, {})
            if sev == "INFO" and status.startswith("5"):
                sev = "MEDIUM"
            events.append(make_event(ts, "weblog:http", f"HTTP {status}", "", user, sev, summary, detail, path.name))

    return events


def load_rows_from_file(path: Path) -> list[dict[str, Any]]:
    suffix = path.suffix.lower()
    if suffix == ".csv":
        raw = path.read_text(encoding="utf-8-sig", errors="replace")
        if not raw.strip():
            return []
        reader = csv.DictReader(raw.splitlines())
        return [dict(r) for r in reader if r]
    if suffix == ".json":
        data = json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
        if isinstance(data, list):
            return [r for r in data if isinstance(r, dict)]
        if isinstance(data, dict):
            for key in ("results", "rows", "events", "records", "data"):
                if isinstance(data.get(key), list):
                    return [r for r in data[key] if isinstance(r, dict)]
            return [data]
    if suffix == ".jsonl":
        rows: list[dict[str, Any]] = []
        for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            if line.strip():
                obj = json.loads(line)
                if isinstance(obj, dict):
                    rows.append(obj)
        return rows
    return []


def collect_events(inputs: list[Path]) -> tuple[list[dict[str, str]], list[str]]:
    files: list[Path] = []
    for inp in inputs:
        if inp.is_dir():
            for ext in ("*.csv", "*.json", "*.jsonl", "*.log"):
                files.extend(sorted(inp.rglob(ext)))
        elif inp.is_file():
            files.append(inp)

    all_events: list[dict[str, str]] = []
    skipped: list[str] = []
    for fp in files:
        if fp.name in IGNORED_NON_TIMELINE_FILES:
            continue
        try:
            if fp.suffix.lower() == ".log":
                all_events.extend(parse_web_log_file(fp))
                continue
            rows = load_rows_from_file(fp)
        except Exception as exc:
            skipped.append(f"{fp.name}: {exc}")
            continue
        if not rows:
            continue
        headers = set(rows[0].keys())
        source = detect_source(fp, headers)
        for row in rows:
            all_events.extend(normalize_row(source, fp, row))
    return all_events, skipped


def filter_events(
    events: list[dict[str, str]],
    start: dt.datetime | None = None,
    end: dt.datetime | None = None,
    search: str = "",
    regex_pat: str = "",
    sources: list[str] | None = None,
    tactics: list[str] | None = None,
    only_flagged: bool = False,
    dedup: bool = False,
) -> list[dict[str, str]]:
    kw = search.lower().strip()
    compiled = re.compile(regex_pat, re.IGNORECASE) if regex_pat else None
    src_filters = [s.lower().strip() for s in (sources or []) if s.strip()]
    tac_filters = [t.lower().strip() for t in (tactics or []) if t.strip()]
    seen: set[tuple[str, str, str, str]] = set()
    kept: list[dict[str, str]] = []

    for ev in events:
        ts = parse_timestamp(ev["TimeUtc"])
        if start and ts and ts < start:
            continue
        if end and ts and ts > end:
            continue
        if src_filters and not any(sf in ev["Source"].lower() for sf in src_filters):
            continue
        if tac_filters and ev.get("Tactic", "").lower() not in tac_filters:
            continue
        if only_flagged and ev["Severity"] == "INFO":
            continue
        if kw or compiled:
            hay = " ".join((ev["Source"], ev["Tactic"], ev["EventType"], ev["Host"], ev["User"], ev["Summary"], ev["Detail"]))
            if kw and kw not in hay.lower():
                continue
            if compiled and not compiled.search(hay):
                continue
        if dedup:
            key = (ev["TimeUtc"], ev["Source"], ev["Host"], ev["Summary"])
            if key in seen:
                continue
            seen.add(key)
        kept.append(ev)

    kept.sort(key=lambda e: e["TimeUtc"])
    return kept


def extract_iocs(events: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Extract deduplicated public IPs, URLs, domains, and SHA-256 hashes across timeline."""
    counts: dict[tuple[str, str], dict[str, Any]] = {}

    def record(ioc_type: str, value: str, ts: str, src: str) -> None:
        v = value.rstrip(".,;)]}")
        if not v:
            return
        key = (ioc_type, v.lower() if ioc_type != "URL" else v)
        entry = counts.get(key)
        if not entry:
            counts[key] = {
                "Type": ioc_type,
                "Value": v,
                "Defanged": defang(v) if ioc_type in {"IPv4", "Domain", "URL"} else v,
                "Hits": 1,
                "FirstSeenUtc": ts,
                "LastSeenUtc": ts,
                "Sources": {src},
            }
        else:
            entry["Hits"] += 1
            entry["FirstSeenUtc"] = min(entry["FirstSeenUtc"], ts)
            entry["LastSeenUtc"] = max(entry["LastSeenUtc"], ts)
            entry["Sources"].add(src)

    for ev in events:
        blob = f"{ev['Summary']} {ev['Detail']}"
        ts = ev["TimeUtc"]
        src = ev["Source"]
        for ip in IPV4_RE.findall(blob):
            if _is_public_ipv4(ip):
                record("IPv4", ip, ts, src)
        for url in URL_RE.findall(blob):
            record("URL", url, ts, src)
            dm = DOMAIN_FROM_URL_RE.search(url)
            if dm and not IPV4_RE.fullmatch(dm.group(1)):
                record("Domain", dm.group(1).lower(), ts, src)
        for sha in SHA256_RE.findall(blob):
            if sha in {"0" * 64, "1" * 64}:
                continue
            record("SHA256", sha.lower(), ts, src)

    result = []
    for entry in counts.values():
        result.append({
            "Type": entry["Type"],
            "Value": entry["Value"],
            "Defanged": entry["Defanged"],
            "Hits": entry["Hits"],
            "FirstSeenUtc": entry["FirstSeenUtc"],
            "LastSeenUtc": entry["LastSeenUtc"],
            "Sources": "; ".join(sorted(entry["Sources"])),
        })
    result.sort(key=lambda x: (x["Type"], -x["Hits"], x["Value"]))
    return result


def render_summary_md(events: list[dict[str, str]], iocs: list[dict[str, Any]]) -> str:
    sev = Counter(e["Severity"] for e in events)
    srcs = Counter(e["Source"] for e in events)
    tactics = Counter(e["Tactic"] for e in events if e["Tactic"] != "general")
    hosts = Counter(e["Host"] for e in events if e["Host"])
    users = Counter(e["User"] for e in events if e["User"])

    time_range = f"`{events[0]['TimeUtc']}` → `{events[-1]['TimeUtc']}`" if events else "N/A"
    lines = [
        "# Incident Timeline Summary",
        "",
        f"- **Events:** {len(events)} (`HIGH`: {sev.get('HIGH', 0)}, `MEDIUM`: {sev.get('MEDIUM', 0)}, `INFO`: {sev.get('INFO', 0)})",
        f"- **Time Range (UTC):** {time_range}",
        f"- **Hosts:** {', '.join(f'`{h}` ({c})' for h, c in hosts.most_common(10)) or 'N/A'}",
        f"- **Users:** {', '.join(f'`{u}` ({c})' for u, c in users.most_common(10)) or 'N/A'}",
        "",
        "## Sources Breakdown",
        "",
        "| Source | Events |",
        "| --- | ---: |",
    ]
    for src, cnt in srcs.most_common():
        lines.append(f"| `{src}` | {cnt} |")

    if tactics:
        lines.extend(["", "## High-Level Tactics Observed", "", "| Tactic | Events |", "| --- | ---: |"])
        for tac, cnt in tactics.most_common():
            lines.append(f"| `{tac}` | {cnt} |")

    high_events = [e for e in events if e["Severity"] in {"HIGH", "MEDIUM"}][:25]
    if high_events:
        lines.extend(["", "## Key Findings (`HIGH` / `MEDIUM`)", "", "| Time (UTC) | Sev | Tactic | Source | Summary |", "| --- | --- | --- | --- | --- |"])
        for ev in high_events:
            lines.append(f"| `{ev['TimeUtc']}` | `{ev['Severity']}` | `{ev['Tactic']}` | `{ev['Source']}` | {ev['Summary'].replace('|', '/')} |")

    if iocs:
        lines.extend(["", "## Extracted IOCs (Defanged)", "", "| Type | Defanged Value | Hits | First Seen (UTC) |", "| --- | --- | ---: | --- |"])
        for ioc in iocs[:40]:
            lines.append(f"| `{ioc['Type']}` | `{ioc['Defanged']}` | {ioc['Hits']} | `{ioc['FirstSeenUtc']}` |")

    lines.append("")
    return "\n".join(lines)


def write_outputs(events: list[dict[str, str]], iocs: list[dict[str, Any]], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    fieldnames = ["TimeUtc", "Severity", "Tactic", "Source", "EventType", "Host", "User", "Summary", "Detail", "SourceFile"]

    with (out_dir / "timeline.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(events)

    with (out_dir / "timeline.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for ev in events:
            fh.write(json.dumps(ev, ensure_ascii=False) + "\n")

    ioc_fields = ["Type", "Value", "Defanged", "Hits", "FirstSeenUtc", "LastSeenUtc", "Sources"]
    with (out_dir / "iocs.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=ioc_fields)
        writer.writeheader()
        writer.writerows(iocs)

    (out_dir / "iocs.json").write_text(json.dumps(iocs, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out_dir / "summary.md").write_text(render_summary_md(events, iocs), encoding="utf-8", newline="\n")
    (out_dir / "timeline.html").write_text(render_html(events, iocs), encoding="utf-8", newline="\n")


def render_html(events: list[dict[str, str]], iocs: list[dict[str, Any]]) -> str:
    sev_counts = Counter(e["Severity"] for e in events)
    src_counts = Counter(e["Source"] for e in events)
    tac_counts = Counter(e["Tactic"] for e in events)
    src_opts = "\n".join(
        f'<option value="{html.escape(src)}">{html.escape(src)} ({cnt})</option>'
        for src, cnt in sorted(src_counts.items())
    )
    tac_opts = "\n".join(
        f'<option value="{html.escape(t)}">{html.escape(t)} ({cnt})</option>'
        for t, cnt in sorted(tac_counts.items())
    )
    payload_events = json.dumps(events, ensure_ascii=False).replace("</", "<\\/")
    payload_iocs = json.dumps(iocs, ensure_ascii=False).replace("</", "<\\/")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>SOC Multi-Artifact Timeline v2</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#0b1120; color:#e2e8f0; margin:0; padding:20px; }}
  .wrap {{ max-width: 1440px; margin: 0 auto; }}
  h1 {{ margin:0 0 6px; font-size:22px; }}
  .sub {{ color:#94a3b8; font-size:13px; margin-bottom:16px; }}
  .stats {{ display:flex; gap:12px; flex-wrap:wrap; margin-bottom:16px; }}
  .card {{ background:#111c33; border:1px solid #263554; border-radius:10px; padding:10px 16px; min-width:110px; }}
  .card .lbl {{ font-size:11px; color:#94a3b8; text-transform:uppercase; }}
  .card .val {{ font-size:22px; font-weight:700; margin-top:2px; }}
  .high {{ color:#f87171; }} .medium {{ color:#fbbf24; }} .info {{ color:#38bdf8; }}
  .panel {{ background:#111c33; border:1px solid #263554; border-radius:10px; padding:14px; margin-bottom:14px; }}
  .panel h2 {{ margin:0 0 10px; font-size:14px; color:#cbd5e1; }}
  .hist {{ display:flex; align-items:flex-end; gap:3px; height:64px; }}
  .bar {{ flex:1; background:#38bdf8; border-radius:3px 3px 0 0; min-width:4px; opacity:.85; }}
  .bar.has-high {{ background:#f87171; }}
  .bar.has-med {{ background:#fbbf24; }}
  .controls {{ display:flex; gap:8px; flex-wrap:wrap; margin-bottom:12px; }}
  input, select, button {{ background:#111c33; color:#e2e8f0; border:1px solid #334155; border-radius:8px; padding:8px 11px; font-size:12.5px; }}
  input {{ flex:1; min-width:220px; }}
  button {{ cursor:pointer; background:#1e3a8a; border-color:#3b82f6; font-weight:600; }}
  button:hover {{ background:#2563eb; }}
  table {{ width:100%; border-collapse:collapse; font-size:12px; background:#111c33; border-radius:10px; overflow:hidden; }}
  th, td {{ border-bottom:1px solid #1e293b; padding:7px 8px; text-align:left; vertical-align:top; }}
  th {{ background:#172542; color:#94a3b8; position:sticky; top:0; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:11px; word-break:break-word; }}
  .badge {{ display:inline-block; padding:2px 7px; border-radius:999px; font-size:10px; font-weight:700; }}
  .badge.HIGH {{ background:#7f1d1d; color:#fecaca; }}
  .badge.MEDIUM {{ background:#78350f; color:#fde68a; }}
  .badge.INFO {{ background:#0c4a6e; color:#bae6fd; }}
  .pill {{ display:inline-block; padding:2px 6px; border-radius:6px; background:#1e293b; color:#cbd5e1; font-size:10.5px; }}
  details summary {{ cursor:pointer; font-weight:600; font-size:13px; color:#cbd5e1; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>SOC Multi-Artifact Timeline</h1>
  <div class="sub">Interactive UTC / Local investigation view · Histogram, IOCs, Tactic filter & CSV export (zero external CDN)</div>
  <div class="stats">
    <div class="card"><div class="lbl">Total</div><div class="val">{len(events)}</div></div>
    <div class="card"><div class="lbl">High</div><div class="val high">{sev_counts.get('HIGH', 0)}</div></div>
    <div class="card"><div class="lbl">Medium</div><div class="val medium">{sev_counts.get('MEDIUM', 0)}</div></div>
    <div class="card"><div class="lbl">IOCs</div><div class="val info">{len(iocs)}</div></div>
    <div class="card"><div class="lbl">Showing</div><div class="val" id="shownCount">{len(events)}</div></div>
  </div>
  <div class="panel">
    <h2>Activity Histogram (by minute bucket)</h2>
    <div class="hist" id="hist"></div>
  </div>
  <div class="panel">
    <details>
      <summary>Extracted IOCs ({len(iocs)}) — click to inspect defanged values</summary>
      <div style="margin-top:10px; overflow-x:auto;">
        <table>
          <thead><tr><th>Type</th><th>Defanged</th><th>Hits</th><th>First Seen</th><th>Sources</th></tr></thead>
          <tbody id="iocRows"></tbody>
        </table>
      </div>
    </details>
  </div>
  <div class="controls">
    <input id="searchBox" type="text" placeholder="Search host, user, command, URL, Event ID..." />
    <select id="sourceFilter"><option value="">All Sources</option>{src_opts}</select>
    <select id="tacticFilter"><option value="">All Tactics</option>{tac_opts}</select>
    <select id="sevFilter"><option value="">All Severities</option><option value="HIGH">HIGH</option><option value="MEDIUM">MEDIUM</option><option value="INFO">INFO</option></select>
    <select id="tzSelect"><option value="0">UTC</option><option value="2">UTC+2 (Cairo)</option><option value="3">UTC+3 (KSA)</option></select>
    <button id="exportBtn" type="button">Export Filtered CSV</button>
  </div>
  <table>
    <thead><tr><th>Time</th><th>Sev</th><th>Tactic</th><th>Source</th><th>Type</th><th>Host</th><th>User</th><th>Summary</th><th>Detail</th></tr></thead>
    <tbody id="rows"></tbody>
  </table>
</div>
<script>
const EVENTS = {payload_events};
const IOCS = {payload_iocs};
const tbody = document.getElementById('rows');
const iocRows = document.getElementById('iocRows');
const histEl = document.getElementById('hist');
const searchBox = document.getElementById('searchBox');
const sourceFilter = document.getElementById('sourceFilter');
const tacticFilter = document.getElementById('tacticFilter');
const sevFilter = document.getElementById('sevFilter');
const tzSelect = document.getElementById('tzSelect');
const shownCount = document.getElementById('shownCount');
let currentFiltered = EVENTS;

function esc(s) {{
  return String(s || '').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
}}
function fmtTime(iso, offsetHrs) {{
  if (!offsetHrs) return iso;
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  const shifted = new Date(d.getTime() + offsetHrs * 3600000);
  return shifted.toISOString().replace('Z', (offsetHrs >= 0 ? '+' : '') + String(offsetHrs).padStart(2,'0') + ':00');
}}
function renderHist(list) {{
  const buckets = new Map();
  list.forEach(e => {{
    const key = e.TimeUtc.slice(0, 16);
    const b = buckets.get(key) || {{ count: 0, high: false, med: false }};
    b.count++;
    if (e.Severity === 'HIGH') b.high = true;
    if (e.Severity === 'MEDIUM') b.med = true;
    buckets.set(key, b);
  }});
  const entries = Array.from(buckets.entries()).slice(-80);
  const max = Math.max(1, ...entries.map(([,v]) => v.count));
  histEl.innerHTML = entries.map(([k, v]) => {{
    const h = Math.max(6, Math.round((v.count / max) * 100));
    const cls = v.high ? 'bar has-high' : (v.med ? 'bar has-med' : 'bar');
    return `<div class="${{cls}}" style="height:${{h}}%" title="${{esc(k)}} UTC: ${{v.count}} event(s)"></div>`;
  }}).join('');
}}
function render() {{
  const q = searchBox.value.toLowerCase().trim();
  const src = sourceFilter.value;
  const tac = tacticFilter.value;
  const sev = sevFilter.value;
  const off = Number(tzSelect.value || 0);
  currentFiltered = EVENTS.filter(e => {{
    if (src && e.Source !== src) return false;
    if (tac && e.Tactic !== tac) return false;
    if (sev && e.Severity !== sev) return false;
    if (q) {{
      const hay = (e.Source + ' ' + e.Tactic + ' ' + e.EventType + ' ' + e.Host + ' ' + e.User + ' ' + e.Summary + ' ' + e.Detail).toLowerCase();
      if (!hay.includes(q)) return false;
    }}
    return true;
  }});
  shownCount.textContent = currentFiltered.length;
  renderHist(currentFiltered);
  tbody.innerHTML = currentFiltered.slice(0, 2000).map(e =>
    `<tr><td class="mono">${{esc(fmtTime(e.TimeUtc, off))}}</td><td><span class="badge ${{esc(e.Severity)}}">${{esc(e.Severity)}}</span></td>` +
    `<td><span class="pill">${{esc(e.Tactic)}}</span></td><td>${{esc(e.Source)}}</td><td>${{esc(e.EventType)}}</td>` +
    `<td>${{esc(e.Host)}}</td><td>${{esc(e.User)}}</td><td><strong>${{esc(e.Summary)}}</strong></td><td class="mono">${{esc(e.Detail)}}</td></tr>`
  ).join('');
}}
function exportCsv() {{
  const cols = ['TimeUtc','Severity','Tactic','Source','EventType','Host','User','Summary','Detail','SourceFile'];
  const csvEsc = v => '"' + String(v || '').replace(/"/g, '""') + '"';
  const lines = [cols.join(',')].concat(currentFiltered.map(e => cols.map(c => csvEsc(e[c])).join(',')));
  const blob = new Blob([lines.join('\\n')], {{ type: 'text/csv;charset=utf-8;' }});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'timeline_filtered.csv';
  a.click();
}}
iocRows.innerHTML = IOCS.map(i =>
  `<tr><td><span class="pill">${{esc(i.Type)}}</span></td><td class="mono">${{esc(i.Defanged)}}</td><td>${{i.Hits}}</td><td class="mono">${{esc(i.FirstSeenUtc)}}</td><td>${{esc(i.Sources)}}</td></tr>`
).join('') || '<tr><td colspan="5" style="color:#94a3b8">No public IOCs extracted.</td></tr>';
searchBox.addEventListener('input', render);
sourceFilter.addEventListener('change', render);
tacticFilter.addEventListener('change', render);
sevFilter.addEventListener('change', render);
tzSelect.addEventListener('change', render);
document.getElementById('exportBtn').addEventListener('click', exportCsv);
render();
</script>
</body>
</html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Merge win-live-triage, web logs, MDE, CrowdStrike, FortiSIEM, and EZTools exports into one UTC timeline."
    )
    parser.add_argument("inputs", nargs="+", type=Path, help="Input files or folders (CSV / JSON / JSONL / LOG)")
    parser.add_argument("-o", "--output", type=Path, default=Path("timeline_out"), help="Output directory")
    parser.add_argument("--start", help="Include events >= this ISO UTC timestamp")
    parser.add_argument("--end", help="Include events <= this ISO UTC timestamp")
    parser.add_argument("--around", help="Pivot timestamp (ISO UTC) to filter +/- window minutes around an IOC")
    parser.add_argument("--window-minutes", type=int, default=15, help="Half-window in minutes for --around (default: 15)")
    parser.add_argument("--search", default="", help="Case-insensitive substring filter")
    parser.add_argument("--regex", default="", help="Case-insensitive regex filter")
    parser.add_argument("--source", action="append", help="Filter by source substring (repeatable)")
    parser.add_argument("--tactic", action="append", help="Filter by high-level tactic (repeatable)")
    parser.add_argument("--only-flagged", action="store_true", help="Keep only MEDIUM/HIGH heuristic events")
    parser.add_argument("--dedup", action="store_true", help="Deduplicate identical timestamp+source+host+summary rows")
    args = parser.parse_args(argv)

    start_dt = parse_timestamp(args.start) if args.start else None
    end_dt = parse_timestamp(args.end) if args.end else None
    if args.around:
        pivot = parse_timestamp(args.around)
        if not pivot:
            print(f"Error: invalid --around timestamp: {args.around}", file=sys.stderr)
            return 2
        delta = dt.timedelta(minutes=args.window_minutes)
        start_dt = pivot - delta
        end_dt = pivot + delta

    raw_events, skipped = collect_events(args.inputs)
    filtered = filter_events(
        raw_events,
        start=start_dt,
        end=end_dt,
        search=args.search,
        regex_pat=args.regex,
        sources=args.source,
        tactics=args.tactic,
        only_flagged=args.only_flagged,
        dedup=args.dedup,
    )
    iocs = extract_iocs(filtered)
    write_outputs(filtered, iocs, args.output)

    print(f"Timeline built: {len(filtered)} event(s) (from {len(raw_events)} raw), {len(iocs)} IOC(s).")
    print(f"  CSV     : {args.output / 'timeline.csv'}")
    print(f"  JSONL   : {args.output / 'timeline.jsonl'}")
    print(f"  HTML    : {args.output / 'timeline.html'}")
    print(f"  Summary : {args.output / 'summary.md'}")
    print(f"  IOCs    : {args.output / 'iocs.csv'} / iocs.json")
    if skipped:
        print(f"  Skipped {len(skipped)} file(s): {', '.join(skipped)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
