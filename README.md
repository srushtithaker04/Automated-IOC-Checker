# Automated IOC Checker

A Python-based command-line tool to automate Indicator of Compromise (IOC) 
triage using the VirusTotal API.

## What it does
- Auto-detects IOC type — IP addresses, domains, and file hashes (MD5/SHA256)
- Queries VirusTotal's database of 70+ security vendors
- Returns verdict, reputation score, and contextual metadata for each IOC
- Generates a structured threat report automatically

## Tools & Technologies
- Python
- VirusTotal API v3
- requests library

## Setup
1. Clone the repository
2. Install dependencies:
pip install requests
3. Create a config.py file with your VirusTotal API key:
API_KEY = "your_api_key_here"
4. Add your IOCs to iocs.txt (one per line)
5. Run:
python ioc_checker.py

## Supported IOC Types
| Type | Example |
|---|---|
| IP Address | 185.220.101.45 |
| Domain | malware-test.com |
| MD5 Hash | 44d88612fea8a8f36de82e1278abb02f |
| SHA256 Hash | e3b0c44298fc1c149afbf4c8996fb924... |

## Output

==================================================
     AUTOMATED IOC CHECKER — VirusTotal API
     Report Generated: 2026-04-19 15:12:44
==================================================

[*] Total IOCs to check: 6

==================================================
[IP] Checking: 8.8.8.8
    Reputation Score : 537
    Malicious        : 0
    Suspicious       : 0
    Harmless         : 58
    ✅ VERDICT: CLEAN

==================================================
[IP] Checking: 185.220.101.45
    Reputation Score : -22
    Malicious        : 16
    Suspicious       : 3
    Harmless         : 46
    ⚠️  VERDICT: MALICIOUS

==================================================
[DOMAIN] Checking: google.com
    Malicious        : 0
    Suspicious       : 0
    Harmless         : 67
    Categories       : personal network storage, personal network storage and backup, File Sharing/Storage (alphaMountain.ai), filesharing
    ✅ VERDICT: CLEAN

==================================================
[DOMAIN] Checking: malware-test.com
    Malicious        : 0
    Suspicious       : 0
    Harmless         : 60
    ✅ VERDICT: CLEAN

==================================================
[HASH] Checking: 44d88612fea8a8f36de82e1278abb02f
    File Name        : TieringEngineService.exe
    File Type        : Powershell
    Malicious        : 66
    Suspicious       : 0
    Harmless         : 0
    ⚠️  VERDICT: MALICIOUS

==================================================
[HASH] Checking: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    File Name        : android-cts-7.1_r6-linux_x86-arm.zip
    File Type        : unknown
    Malicious        : 0
    Suspicious       : 0
    Harmless         : 0
    ✅ VERDICT: CLEAN

==================================================
     SCAN COMPLETE
==================================================

## Disclaimer
This tool is built for educational and SOC training purposes only.
API key required — get a free key at virustotal.com