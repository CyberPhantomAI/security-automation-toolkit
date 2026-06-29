#!/usr/bin/env python3
"""
Security Automation Toolkit — Usama Hassan (CyberPhantomAI)
============================================================
One entry point for all three modules:

  1. VirusTotal IOC Checker   — vt_checker.py
  2. Log Aggregator           — log_aggregator.py
  3. IOC Extractor            — ioc_extractor.py

Usage:
  python run_toolkit.py                  # interactive menu
  python run_toolkit.py --vt --hash <h>  # direct passthrough
  python run_toolkit.py --extract --file report.txt --defang
  python run_toolkit.py --aggregate --dir /var/log/
"""

import argparse
import subprocess
import sys
from pathlib import Path

SCRIPTS = Path(__file__).parent / "scripts"

BANNER = r"""
 ____                      _ _         _          _   _             
/ ___|  ___  ___ _   _ ___(_) |_ _   _| |    __ _| |_| |__  ___    
\___ \ / _ \/ __| | | / __| | __| | | | |   / _` | __| '_ \/ __|   
 ___) |  __/ (__| |_| \__ \ | |_| |_| | |__| (_| | |_| |_) \__ \   
|____/ \___|\___|\__,_|___/_|\__|\__, |_____\__,_|\__|_.__/|___/   
                                  |___/                              
   Automation Toolkit — Usama Hassan | github.com/CyberPhantomAI
"""

MENU = """
  ┌─────────────────────────────────────────────────────┐
  │  [1]  VirusTotal IOC Checker                        │
  │  [2]  Log Aggregator                                │
  │  [3]  IOC Extractor                                 │
  │  [4]  Pipeline: Extract IOCs → Check on VT          │
  │  [0]  Exit                                          │
  └─────────────────────────────────────────────────────┘
"""


def run(script: str, extra_args: list[str] = None):
    cmd = [sys.executable, str(SCRIPTS / script)] + (extra_args or [])
    subprocess.run(cmd)


def interactive_menu():
    print(BANNER)
    while True:
        print(MENU)
        choice = input("  Select option: ").strip()

        if choice == "0":
            print("\n  Bye!\n")
            break

        elif choice == "1":
            print("\n  VT Checker — options: --hash, --url, --ip, --file, --batch")
            args = input("  Args: ").strip().split()
            run("vt_checker.py", args)

        elif choice == "2":
            print("\n  Log Aggregator — options: --syslog, --winlog, --apache, --dir")
            args = input("  Args: ").strip().split()
            run("log_aggregator.py", args)

        elif choice == "3":
            print("\n  IOC Extractor — options: --file, --text, --dir, --defang")
            args = input("  Args: ").strip().split()
            run("ioc_extractor.py", args)

        elif choice == "4":
            print("\n  Pipeline: Extract IOCs from a file, then check them on VT")
            target = input("  Target file: ").strip()
            defang = input("  Defang output? [y/N]: ").strip().lower() == "y"
            
            ioc_args = ["--file", target]
            if defang:
                ioc_args.append("--defang")
            
            print("\n[*] Step 1 — Extracting IOCs...")
            run("ioc_extractor.py", ioc_args)
            
            print("\n[*] Step 2 — Checking hashes/IPs/URLs on VirusTotal...")
            from pathlib import Path
            import glob, json, os
            ioc_dir = Path(__file__).parent / "iocs"
            reports = sorted(ioc_dir.glob("iocs_*.json"))
            if reports:
                latest = reports[-1]
                with open(latest) as f:
                    data = json.load(f)
                iocs = data.get("iocs", {})
                hashes = iocs.get("sha256", []) + iocs.get("sha1", []) + iocs.get("md5", [])
                ips    = iocs.get("ipv4", [])
                urls   = iocs.get("url", [])
                
                for h in hashes[:5]:
                    run("vt_checker.py", ["--hash", h])
                for ip in ips[:5]:
                    run("vt_checker.py", ["--ip", ip])
                for url in urls[:5]:
                    run("vt_checker.py", ["--url", url])
            else:
                print("[!] No IOC report found to process.")

        else:
            print("  Invalid choice.")


def main():
    parser = argparse.ArgumentParser(
        description="Security Automation Toolkit — Usama Hassan"
    )
    parser.add_argument("--vt",        action="store_true", help="VirusTotal checker")
    parser.add_argument("--extract",   action="store_true", help="IOC extractor")
    parser.add_argument("--aggregate", action="store_true", help="Log aggregator")
    
    known, passthrough = parser.parse_known_args()

    if known.vt:
        run("vt_checker.py", passthrough)
    elif known.extract:
        run("ioc_extractor.py", passthrough)
    elif known.aggregate:
        run("log_aggregator.py", passthrough)
    else:
        interactive_menu()


if __name__ == "__main__":
    main()
