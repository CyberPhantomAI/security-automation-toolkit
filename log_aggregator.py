#!/usr/bin/env python3
"""
Log Aggregator — Usama Hassan (CyberPhantomAI)
Collects and normalises logs from multiple sources into a unified JSON format.

Sources supported:
  - Windows Event Log exports (.evtx via python-evtx, or .txt/.csv exports)
  - Linux syslog / auth.log
  - Custom application log files
  - Directory watch (all .log files in a folder)

Usage:
  python log_aggregator.py --syslog /var/log/auth.log
  python log_aggregator.py --winlog events.txt
  python log_aggregator.py --dir /var/log/ --pattern "*.log"
  python log_aggregator.py --config aggregator.json
"""

import argparse
import json
import os
import re
import sys
import glob
from datetime import datetime
from pathlib import Path
from collections import defaultdict

REPORT_DIR = Path(__file__).parent.parent / "logs"
REPORT_DIR.mkdir(exist_ok=True)

# ─── Severity mapping ─────────────────────────────────────────────────────────
SEVERITY_MAP = {
    "emergency": 0, "emerg": 0,
    "alert":     1,
    "critical":  2, "crit": 2,
    "error":     3, "err":  3,
    "warning":   4, "warn": 4,
    "notice":    5,
    "info":      6, "information": 6,
    "debug":     7,
}

# ─── Regex patterns ───────────────────────────────────────────────────────────
SYSLOG_RE = re.compile(
    r"(?P<month>\w{3})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<process>[^\[:\s]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.+)"
)

WINLOG_RE = re.compile(
    r"(?P<date>\d{4}-\d{2}-\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<level>\w+)\s+(?P<source>[^\s]+)\s+(?P<event_id>\d+)\s+(?P<message>.+)"
)

APACHE_RE = re.compile(
    r"(?P<ip>[\d\.]+)\s+-\s+-\s+\[(?P<datetime>[^\]]+)\]\s+"
    r'"(?P<method>\w+)\s+(?P<path>[^\s]+)\s+(?P<proto>[^"]+)"\s+'
    r"(?P<status>\d{3})\s+(?P<size>\d+|-)"
)

GENERIC_TS_RE = re.compile(
    r"(?P<ts>\d{4}[-/]\d{2}[-/]\d{2}[T\s]\d{2}:\d{2}:\d{2})"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?"
)

SEVERITY_RE = re.compile(
    r"\b(emergency|emerg|alert|critical|crit|error|err|warning|warn|notice|info|information|debug)\b",
    re.IGNORECASE
)


# ─── Normaliser functions ─────────────────────────────────────────────────────

def parse_syslog_line(line: str, source_file: str) -> dict | None:
    m = SYSLOG_RE.match(line.strip())
    if not m:
        return None
    now_year = datetime.utcnow().year
    ts_str   = f"{m.group('month')} {m.group('day')} {now_year} {m.group('time')}"
    try:
        ts = datetime.strptime(ts_str, "%b %d %Y %H:%M:%S").isoformat()
    except ValueError:
        ts = datetime.utcnow().isoformat()
    
    msg   = m.group("message")
    sev_m = SEVERITY_RE.search(msg)
    sev   = sev_m.group(1).lower() if sev_m else "info"
    
    return {
        "timestamp":   ts,
        "source_file": source_file,
        "log_type":    "syslog",
        "host":        m.group("host"),
        "process":     m.group("process"),
        "pid":         m.group("pid"),
        "severity":    sev,
        "severity_num": SEVERITY_MAP.get(sev, 6),
        "message":     msg,
        "raw":         line.strip()
    }


def parse_winlog_line(line: str, source_file: str) -> dict | None:
    m = WINLOG_RE.match(line.strip())
    if not m:
        return None
    ts = f"{m.group('date')}T{m.group('time')}"
    level = m.group("level").lower()
    sev   = SEVERITY_MAP.get(level, 6)
    return {
        "timestamp":   ts,
        "source_file": source_file,
        "log_type":    "windows_event",
        "event_id":    m.group("event_id"),
        "source":      m.group("source"),
        "severity":    level,
        "severity_num": sev,
        "message":     m.group("message"),
        "raw":         line.strip()
    }


def parse_apache_line(line: str, source_file: str) -> dict | None:
    m = APACHE_RE.match(line.strip())
    if not m:
        return None
    try:
        ts = datetime.strptime(m.group("datetime"), "%d/%b/%Y:%H:%M:%S %z").isoformat()
    except ValueError:
        ts = datetime.utcnow().isoformat()
    status = int(m.group("status"))
    sev    = "error" if status >= 500 else "warning" if status >= 400 else "info"
    return {
        "timestamp":    ts,
        "source_file":  source_file,
        "log_type":     "apache_access",
        "client_ip":    m.group("ip"),
        "method":       m.group("method"),
        "path":         m.group("path"),
        "status_code":  status,
        "severity":     sev,
        "severity_num": SEVERITY_MAP.get(sev, 6),
        "message":      f"{m.group('method')} {m.group('path')} → {status}",
        "raw":          line.strip()
    }


def parse_generic_line(line: str, source_file: str) -> dict:
    ts_m   = GENERIC_TS_RE.search(line)
    ts     = ts_m.group("ts") if ts_m else datetime.utcnow().isoformat()
    sev_m  = SEVERITY_RE.search(line)
    sev    = sev_m.group(1).lower() if sev_m else "info"
    return {
        "timestamp":    ts,
        "source_file":  source_file,
        "log_type":     "generic",
        "severity":     sev,
        "severity_num": SEVERITY_MAP.get(sev, 6),
        "message":      line.strip(),
        "raw":          line.strip()
    }


def detect_log_type(sample_lines: list[str]) -> str:
    for line in sample_lines[:20]:
        if SYSLOG_RE.match(line.strip()):   return "syslog"
        if WINLOG_RE.match(line.strip()):   return "winlog"
        if APACHE_RE.match(line.strip()):   return "apache"
    return "generic"


def parse_file(filepath: str) -> list[dict]:
    events = []
    path   = Path(filepath)
    if not path.exists():
        print(f"[!] File not found: {filepath}")
        return []
    
    with open(filepath, "r", errors="replace") as f:
        lines = f.readlines()
    
    if not lines:
        return []
    
    log_type = detect_log_type(lines)
    print(f"    [{log_type.upper()}] Detected: {filepath} ({len(lines)} lines)")
    
    parsers = {
        "syslog":  parse_syslog_line,
        "winlog":  parse_winlog_line,
        "apache":  parse_apache_line,
        "generic": parse_generic_line,
    }
    parser = parsers[log_type]
    
    for line in lines:
        line = line.strip()
        if not line:
            continue
        result = parser(line, filepath)
        if result:
            events.append(result)
    
    return events


# ─── Analysis ─────────────────────────────────────────────────────────────────

def generate_summary(events: list[dict]) -> dict:
    total    = len(events)
    by_type  = defaultdict(int)
    by_sev   = defaultdict(int)
    by_host  = defaultdict(int)
    critical = []
    
    for e in events:
        by_type[e.get("log_type", "unknown")] += 1
        by_sev[e.get("severity", "info")]     += 1
        if e.get("host"):
            by_host[e["host"]] += 1
        if e.get("severity_num", 6) <= 3:     # error and above
            critical.append({
                "ts":      e.get("timestamp"),
                "source":  e.get("source_file"),
                "message": e.get("message", "")[:120]
            })
    
    return {
        "total_events":      total,
        "by_log_type":       dict(by_type),
        "by_severity":       dict(by_sev),
        "top_hosts":         dict(sorted(by_host.items(), key=lambda x: -x[1])[:10]),
        "critical_events":   critical[:50],
        "generated_at":      datetime.utcnow().isoformat()
    }


# ─── Output ───────────────────────────────────────────────────────────────────

def save_aggregated(events: list[dict], summary: dict):
    ts       = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    out_path = REPORT_DIR / f"aggregated_{ts}.json"
    sum_path = REPORT_DIR / f"summary_{ts}.json"
    
    with open(out_path, "w") as f:
        json.dump(events, f, indent=2, default=str)
    with open(sum_path, "w") as f:
        json.dump(summary, f, indent=2, default=str)
    
    print(f"\n[+] Aggregated log → {out_path}")
    print(f"[+] Summary        → {sum_path}")
    return out_path, sum_path


def print_summary(summary: dict):
    print("\n" + "═"*50)
    print("  LOG AGGREGATION SUMMARY")
    print("═"*50)
    print(f"  Total Events : {summary['total_events']}")
    print(f"  Log Types    : {summary['by_log_type']}")
    print(f"\n  Severity Breakdown:")
    for sev, count in sorted(summary["by_severity"].items()):
        bar = "█" * min(count // 10, 40)
        print(f"    {sev:<12} {count:>6}  {bar}")
    crit = summary.get("critical_events", [])
    if crit:
        print(f"\n  ⚠  {len(crit)} critical/error events detected!")
        for c in crit[:5]:
            print(f"    [{c.get('ts','?')}] {c.get('message','')[:80]}")
    print("═"*50)


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Log Aggregator — Usama Hassan")
    parser.add_argument("--syslog", help="Linux syslog/auth.log file")
    parser.add_argument("--winlog", help="Windows Event Log export (txt/csv)")
    parser.add_argument("--apache", help="Apache/Nginx access log")
    parser.add_argument("--file",   help="Any log file (auto-detect format)")
    parser.add_argument("--dir",    help="Directory to scan for log files")
    parser.add_argument("--pattern",default="*.log", help="Glob pattern for --dir (default: *.log)")
    parser.add_argument("--config", help="JSON config file listing multiple sources")
    parser.add_argument("--min-severity", default="debug",
                        help="Filter: only keep events >= this severity")
    args = parser.parse_args()

    if not any(vars(args).values()):
        parser.print_help()
        sys.exit(0)

    files = []
    if args.syslog:  files.append(args.syslog)
    if args.winlog:  files.append(args.winlog)
    if args.apache:  files.append(args.apache)
    if args.file:    files.append(args.file)
    if args.dir:
        found = glob.glob(str(Path(args.dir) / args.pattern))
        print(f"[*] Found {len(found)} files matching '{args.pattern}' in {args.dir}")
        files.extend(found)
    if args.config:
        with open(args.config) as f:
            cfg = json.load(f)
        files.extend(cfg.get("sources", []))

    min_sev = SEVERITY_MAP.get(args.min_severity.lower(), 7)
    all_events = []
    
    print(f"\n[*] Aggregating {len(files)} source(s)...")
    for fp in files:
        events = parse_file(fp)
        # apply severity filter
        events = [e for e in events if e.get("severity_num", 6) <= min_sev]
        all_events.extend(events)

    # sort by timestamp
    all_events.sort(key=lambda e: e.get("timestamp", ""))
    
    summary = generate_summary(all_events)
    print_summary(summary)
    save_aggregated(all_events, summary)


if __name__ == "__main__":
    main()
