#!/usr/bin/env python3
"""
IOC Extractor — Usama Hassan (CyberPhantomAI)
Extracts Indicators of Compromise from any text source:
  - IP addresses (v4 & v6)
  - Domain names
  - URLs
  - File hashes (MD5, SHA1, SHA256)
  - Email addresses
  - CVE IDs
  - Registry keys (Windows)
  - File paths (Windows & Linux)

Usage:
  python ioc_extractor.py --file report.txt
  python ioc_extractor.py --text "Found malware at 192.168.1.1..."
  python ioc_extractor.py --file incident.pdf --defang
  python ioc_extractor.py --dir /var/log/ --pattern "*.log"
"""

import argparse
import json
import re
import sys
import glob
from datetime import datetime
from pathlib import Path
from collections import defaultdict

REPORT_DIR = Path(__file__).parent.parent / "iocs"
REPORT_DIR.mkdir(exist_ok=True)

# ─── Regex patterns ───────────────────────────────────────────────────────────
PATTERNS = {
    "ipv4": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
    ),
    "ipv6": re.compile(
        r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"
        r"|\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b"
        r"|\b::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}\b"
    ),
    "domain": re.compile(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
        r"(?:com|net|org|edu|gov|mil|int|io|co|uk|de|ru|cn|br|au|"
        r"xyz|info|biz|top|tk|ml|ga|cf|pw|cc|su|onion|bit)\b",
        re.IGNORECASE
    ),
    "url": re.compile(
        r"https?://(?:[-\w@:%._+~#=]{1,256})"
        r"(?:\.[a-zA-Z0-9()]{1,6})*"
        r"(?:/[-\w@:%._+~#?&/=]*)?",
        re.IGNORECASE
    ),
    "md5": re.compile(r"\b[0-9a-fA-F]{32}\b"),
    "sha1": re.compile(r"\b[0-9a-fA-F]{40}\b"),
    "sha256": re.compile(r"\b[0-9a-fA-F]{64}\b"),
    "email": re.compile(
        r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"
    ),
    "cve": re.compile(
        r"\bCVE-\d{4}-\d{4,7}\b",
        re.IGNORECASE
    ),
    "registry_key": re.compile(
        r"\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|"
        r"HKLM|HKCU|HKCR)\\[^\s,\"\';\n]{3,}",
        re.IGNORECASE
    ),
    "windows_path": re.compile(
        r"\b[A-Za-z]:\\(?:[^\\/:\*\?\"<>\|\n]{1,255}\\)*[^\\/:\*\?\"<>\|\n]{1,255}",
    ),
    "linux_path": re.compile(
        r"(?<!\w)/(?:[a-zA-Z0-9._\-]+/)*[a-zA-Z0-9._\-]+",
    ),
}

# Private/reserved IPs to exclude from results
PRIVATE_IP_RE = re.compile(
    r"^(?:10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|"
    r"192\.168\.\d+\.\d+|127\.\d+\.\d+\.\d+|0\.0\.0\.0|255\.255\.255\.255)$"
)

COMMON_DOMAINS = {
    "example.com", "google.com", "microsoft.com", "github.com",
    "stackoverflow.com", "localhost.com", "test.com"
}


# ─── Defanging ────────────────────────────────────────────────────────────────

def defang(ioc: str, ioc_type: str) -> str:
    """Return a defanged (safe-to-share) version of an IOC."""
    if ioc_type in ("ipv4", "ipv6"):
        return ioc.replace(".", "[.]")
    elif ioc_type in ("url",):
        return ioc.replace("http", "hxxp").replace(".", "[.]")
    elif ioc_type == "domain":
        return ioc.replace(".", "[.]")
    elif ioc_type == "email":
        parts = ioc.split("@")
        return f"{parts[0]}[@]{parts[1].replace('.', '[.]')}"
    return ioc


# ─── Extractor ────────────────────────────────────────────────────────────────

def extract_iocs(text: str, include_private_ips: bool = False) -> dict:
    results = defaultdict(set)
    
    for ioc_type, pattern in PATTERNS.items():
        matches = pattern.findall(text)
        for m in matches:
            m = m.strip()
            if not m:
                continue
            # Filter private IPs unless requested
            if ioc_type == "ipv4" and not include_private_ips:
                if PRIVATE_IP_RE.match(m):
                    continue
            # Filter common benign domains
            if ioc_type == "domain" and m.lower() in COMMON_DOMAINS:
                continue
            # URLs already captured in domains — remove overlap
            if ioc_type == "domain":
                # skip if it's a substring of an extracted URL
                if any(m in url for url in results.get("url", set())):
                    continue
            results[ioc_type].add(m)
    
    return {k: sorted(v) for k, v in results.items()}


def extract_from_file(filepath: str, include_private: bool = False) -> dict:
    path = Path(filepath)
    if not path.exists():
        print(f"[!] File not found: {filepath}")
        return {}
    
    suffix = path.suffix.lower()
    
    if suffix == ".pdf":
        try:
            import subprocess
            result = subprocess.run(
                ["pdftotext", str(path), "-"],
                capture_output=True, text=True
            )
            text = result.stdout
        except Exception:
            print("[!] pdftotext not available; reading as raw bytes")
            text = path.read_bytes().decode("utf-8", errors="replace")
    else:
        text = path.read_text(errors="replace")
    
    print(f"    Parsed {len(text):,} chars from {filepath}")
    return extract_iocs(text, include_private)


# ─── Output helpers ───────────────────────────────────────────────────────────

COLORS = {
    "ipv4":          "\033[91m",   # red
    "ipv6":          "\033[91m",
    "domain":        "\033[93m",   # yellow
    "url":           "\033[94m",   # blue
    "md5":           "\033[95m",   # magenta
    "sha1":          "\033[95m",
    "sha256":        "\033[95m",
    "email":         "\033[96m",   # cyan
    "cve":           "\033[92m",   # green
    "registry_key":  "\033[33m",   # orange-ish
    "windows_path":  "\033[37m",   # white
    "linux_path":    "\033[37m",
}
RESET = "\033[0m"


def print_iocs(iocs: dict, do_defang: bool = False):
    total = sum(len(v) for v in iocs.values())
    print(f"\n{'═'*55}")
    print(f"  IOC EXTRACTION RESULTS  — {total} indicators found")
    print(f"{'═'*55}")
    
    for ioc_type, values in iocs.items():
        if not values:
            continue
        color = COLORS.get(ioc_type, "")
        print(f"\n  {color}▶ {ioc_type.upper()} ({len(values)}){RESET}")
        for v in values[:50]:      # cap display at 50
            display = defang(v, ioc_type) if do_defang else v
            print(f"    {display}")
        if len(values) > 50:
            print(f"    ... and {len(values)-50} more (see JSON report)")
    print(f"{'═'*55}")


def save_iocs(iocs: dict, sources: list[str], do_defang: bool):
    ts   = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    path = REPORT_DIR / f"iocs_{ts}.json"
    
    output = {
        "extracted_at": datetime.utcnow().isoformat(),
        "sources":      sources,
        "defanged":     do_defang,
        "summary":      {k: len(v) for k, v in iocs.items()},
        "iocs":         {}
    }
    for ioc_type, values in iocs.items():
        if do_defang:
            output["iocs"][ioc_type] = [defang(v, ioc_type) for v in values]
        else:
            output["iocs"][ioc_type] = values
    
    with open(path, "w") as f:
        json.dump(output, f, indent=2)
    print(f"\n[+] IOC report saved: {path}")
    
    # Also write a flat .txt for easy copy-paste into SIEM
    txt_path = REPORT_DIR / f"iocs_{ts}_flat.txt"
    with open(txt_path, "w") as f:
        for ioc_type, values in iocs.items():
            for v in values:
                out = defang(v, ioc_type) if do_defang else v
                f.write(f"{ioc_type}\t{out}\n")
    print(f"[+] Flat IOC list:    {txt_path}")


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="IOC Extractor — Usama Hassan")
    parser.add_argument("--file",    help="File to extract IOCs from (txt, log, pdf)")
    parser.add_argument("--text",    help="Raw text string to parse")
    parser.add_argument("--dir",     help="Directory to scan")
    parser.add_argument("--pattern", default="*.log", help="Glob pattern for --dir")
    parser.add_argument("--defang",  action="store_true",
                        help="Output defanged IOCs (safe for reports/Slack)")
    parser.add_argument("--include-private", action="store_true",
                        help="Include private/RFC1918 IP addresses")
    args = parser.parse_args()

    if not any([args.file, args.text, args.dir]):
        parser.print_help()
        sys.exit(0)

    all_iocs: dict[str, set] = defaultdict(set)
    sources  = []

    if args.text:
        extracted = extract_iocs(args.text, args.include_private)
        for k, v in extracted.items():
            all_iocs[k].update(v)
        sources.append("<inline text>")

    if args.file:
        extracted = extract_from_file(args.file, args.include_private)
        for k, v in extracted.items():
            all_iocs[k].update(v)
        sources.append(args.file)

    if args.dir:
        files = glob.glob(str(Path(args.dir) / args.pattern))
        print(f"[*] Scanning {len(files)} files in {args.dir}")
        for fp in files:
            extracted = extract_from_file(fp, args.include_private)
            for k, v in extracted.items():
                all_iocs[k].update(v)
            sources.append(fp)

    merged = {k: sorted(v) for k, v in all_iocs.items()}
    print_iocs(merged, args.defang)
    save_iocs(merged, sources, args.defang)


if __name__ == "__main__":
    main()
