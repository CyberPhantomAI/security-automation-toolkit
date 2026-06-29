# Security Automation Toolkit
**Usama Hassan | [CyberPhantomAI](https://github.com/CyberPhantomAI)**

---

## Overview

Three Python scripts covering the exact work described in the resume:

| Script | What it does |
|---|---|
| `vt_checker.py` | File hash / URL / IP reputation via VirusTotal API |
| `log_aggregator.py` | Collect & normalise logs from syslog, Windows Event, Apache |
| `ioc_extractor.py` | Extract IPs, hashes, domains, CVEs, URLs from any text |
| `run_toolkit.py` | Interactive menu + pipeline launcher |

---

## Setup

```bash
pip install requests
```

Set your VirusTotal API key (free at virustotal.com):
```bash
export VT_API_KEY="your_key_here"
```

---

## Usage

### Interactive menu
```bash
python run_toolkit.py
```

### VirusTotal Checker
```bash
# Check a hash
python scripts/vt_checker.py --hash 44d88612fea8a8f36de82e1278abb02f

# Check an IP
python scripts/vt_checker.py --ip 185.220.101.45

# Check a URL
python scripts/vt_checker.py --url https://suspicious-site.ru/payload

# Hash a local file and check it
python scripts/vt_checker.py --file malware_sample.exe

# Batch check from a list
python scripts/vt_checker.py --batch iocs.txt
```

### Log Aggregator
```bash
# Linux syslog
python scripts/log_aggregator.py --syslog /var/log/auth.log

# Windows Event Log export
python scripts/log_aggregator.py --winlog windows_events.txt

# Entire directory
python scripts/log_aggregator.py --dir /var/log/ --pattern "*.log"

# Filter only errors and above
python scripts/log_aggregator.py --syslog /var/log/syslog --min-severity error
```

### IOC Extractor
```bash
# From a file
python scripts/ioc_extractor.py --file incident_report.txt

# From raw text
python scripts/ioc_extractor.py --text "Attacker IP: 45.33.32.156, hash: 44d88612fea8a8f36de82e1278abb02f"

# With defanging (safe for reports/Slack)
python scripts/ioc_extractor.py --file report.pdf --defang

# Scan entire log directory
python scripts/ioc_extractor.py --dir /var/log/ --pattern "*.log"
```

### Full Pipeline (Extract → VT Check)
```bash
python run_toolkit.py
# Select option 4, provide file path
```

---

## Output

All outputs saved automatically:
- `logs/`    — aggregated JSON + summary
- `iocs/`    — extracted IOCs in JSON + flat `.txt`
- `reports/` — VirusTotal scan results

---

## IOC Types Detected

- IPv4 & IPv6 addresses
- Domain names
- URLs
- MD5 / SHA1 / SHA256 hashes
- Email addresses
- CVE IDs
- Windows Registry keys
- File paths (Windows & Linux)
