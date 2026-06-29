#!/usr/bin/env python3
"""
VirusTotal API Checker — Usama Hassan (CyberPhantomAI)
Checks file hashes, URLs, and IP addresses against VirusTotal.
Usage:
  python vt_checker.py --hash <MD5/SHA1/SHA256>
  python vt_checker.py --url  <URL>
  python vt_checker.py --ip   <IP>
  python vt_checker.py --batch iocs.txt
"""

import argparse
import hashlib
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

try:
    import requests
except ImportError:
    print("[!] requests not installed. Run: pip install requests")
    sys.exit(1)

# ─── Config ───────────────────────────────────────────────────────────────────
VT_BASE   = "https://www.virustotal.com/api/v3"
REPORT_DIR = Path(__file__).parent.parent / "reports"
REPORT_DIR.mkdir(exist_ok=True)

RISK_LEVELS = {
    (0, 0):    ("CLEAN",    "\033[92m"),   # green
    (1, 4):    ("LOW",      "\033[93m"),   # yellow
    (5, 14):   ("MEDIUM",   "\033[91m"),   # red
    (15, 999): ("HIGH",     "\033[95m"),   # magenta
}
RESET = "\033[0m"


def get_api_key():
    key = os.getenv("VT_API_KEY")
    if not key:
        key = input("Enter your VirusTotal API key: ").strip()
    return key


def risk_color(malicious: int, total: int):
    pct = ""
    if total:
        pct = f" ({malicious}/{total} engines)"
    for (lo, hi), (label, color) in RISK_LEVELS.items():
        if lo <= malicious <= hi:
            return f"{color}[{label}]{RESET}{pct}"
    return f"[UNKNOWN]{pct}"


def vt_get(endpoint: str, api_key: str) -> dict:
    headers = {"x-apikey": api_key}
    resp = requests.get(f"{VT_BASE}/{endpoint}", headers=headers, timeout=20)
    if resp.status_code == 200:
        return resp.json()
    elif resp.status_code == 404:
        return {"error": "Not found in VirusTotal"}
    elif resp.status_code == 429:
        print("[!] Rate limit hit — waiting 60s...")
        time.sleep(60)
        return vt_get(endpoint, api_key)
    else:
        return {"error": f"HTTP {resp.status_code}: {resp.text[:200]}"}


def check_hash(hash_val: str, api_key: str) -> dict:
    print(f"\n[*] Checking hash: {hash_val}")
    data = vt_get(f"files/{hash_val}", api_key)
    if "error" in data:
        return {"ioc": hash_val, "type": "hash", "error": data["error"]}
    
    attr  = data["data"]["attributes"]
    stats = attr.get("last_analysis_stats", {})
    mal   = stats.get("malicious", 0)
    total = sum(stats.values())
    names = attr.get("meaningful_name", "N/A")
    
    result = {
        "ioc":       hash_val,
        "type":      "hash",
        "name":      names,
        "malicious": mal,
        "total":     total,
        "risk":      risk_color(mal, total),
        "tags":      attr.get("tags", []),
        "timestamp": datetime.utcnow().isoformat()
    }
    print(f"    Name:    {names}")
    print(f"    Result:  {risk_color(mal, total)}")
    return result


def check_url(url: str, api_key: str) -> dict:
    import base64
    print(f"\n[*] Checking URL: {url}")
    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    data   = vt_get(f"urls/{url_id}", api_key)
    if "error" in data:
        return {"ioc": url, "type": "url", "error": data["error"]}
    
    attr  = data["data"]["attributes"]
    stats = attr.get("last_analysis_stats", {})
    mal   = stats.get("malicious", 0)
    total = sum(stats.values())
    cats  = list(attr.get("categories", {}).values())[:3]
    
    result = {
        "ioc":       url,
        "type":      "url",
        "malicious": mal,
        "total":     total,
        "risk":      risk_color(mal, total),
        "categories": cats,
        "timestamp": datetime.utcnow().isoformat()
    }
    print(f"    Categories: {', '.join(cats) or 'N/A'}")
    print(f"    Result:     {risk_color(mal, total)}")
    return result


def check_ip(ip: str, api_key: str) -> dict:
    print(f"\n[*] Checking IP: {ip}")
    data = vt_get(f"ip_addresses/{ip}", api_key)
    if "error" in data:
        return {"ioc": ip, "type": "ip", "error": data["error"]}
    
    attr    = data["data"]["attributes"]
    stats   = attr.get("last_analysis_stats", {})
    mal     = stats.get("malicious", 0)
    total   = sum(stats.values())
    country = attr.get("country", "N/A")
    asn     = attr.get("asn", "N/A")
    owner   = attr.get("as_owner", "N/A")
    
    result = {
        "ioc":     ip,
        "type":    "ip",
        "country": country,
        "asn":     asn,
        "owner":   owner,
        "malicious": mal,
        "total":   total,
        "risk":    risk_color(mal, total),
        "timestamp": datetime.utcnow().isoformat()
    }
    print(f"    Country: {country} | ASN: {asn} | Owner: {owner}")
    print(f"    Result:  {risk_color(mal, total)}")
    return result


def hash_file(path: str) -> str:
    """Compute SHA256 of a local file."""
    sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def detect_ioc_type(ioc: str) -> str:
    import re
    ioc = ioc.strip()
    if re.match(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$", ioc):
        return "hash"
    elif re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ioc):
        return "ip"
    elif ioc.startswith("http://") or ioc.startswith("https://"):
        return "url"
    else:
        return "unknown"


def batch_check(filepath: str, api_key: str) -> list:
    results = []
    with open(filepath) as f:
        iocs = [l.strip() for l in f if l.strip() and not l.startswith("#")]
    
    print(f"[*] Batch checking {len(iocs)} IOCs from {filepath}")
    for i, ioc in enumerate(iocs, 1):
        kind = detect_ioc_type(ioc)
        if kind == "hash":
            r = check_hash(ioc, api_key)
        elif kind == "ip":
            r = check_ip(ioc, api_key)
        elif kind == "url":
            r = check_url(ioc, api_key)
        else:
            print(f"[!] Skipping unknown IOC type: {ioc}")
            continue
        results.append(r)
        if i % 4 == 0:               # Free API: 4 req/min
            print("    [*] Rate limit pause (15s)...")
            time.sleep(15)
    return results


def save_report(results: list):
    ts   = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    path = REPORT_DIR / f"vt_report_{ts}.json"
    with open(path, "w") as f:
        json.dump(results, f, indent=2, default=str)
    print(f"\n[+] Report saved: {path}")
    
    # Summary
    flagged = [r for r in results if r.get("malicious", 0) >= 1]
    print(f"[+] Summary: {len(flagged)}/{len(results)} IOCs flagged as malicious")


# ─── Main ─────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="VirusTotal IOC Checker — Usama Hassan"
    )
    parser.add_argument("--hash",  help="MD5 / SHA1 / SHA256 hash")
    parser.add_argument("--url",   help="URL to check")
    parser.add_argument("--ip",    help="IP address to check")
    parser.add_argument("--file",  help="Local file (auto-hashes it)")
    parser.add_argument("--batch", help="Text file with one IOC per line")
    args = parser.parse_args()

    if not any(vars(args).values()):
        parser.print_help()
        sys.exit(0)

    api_key = get_api_key()
    results = []

    if args.hash:
        results.append(check_hash(args.hash, api_key))
    if args.url:
        results.append(check_url(args.url, api_key))
    if args.ip:
        results.append(check_ip(args.ip, api_key))
    if args.file:
        print(f"[*] Hashing file: {args.file}")
        h = hash_file(args.file)
        print(f"    SHA256: {h}")
        results.append(check_hash(h, api_key))
    if args.batch:
        results = batch_check(args.batch, api_key)

    if results:
        save_report(results)


if __name__ == "__main__":
    main()
