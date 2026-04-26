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

## 📸 Output Screenshots

### 🔹 Output 1
![Output1](Output%20Images/ioc%20checker%20terminal%20output1.jpeg)

### 🔹 Output 2
![Output2](Output%20Images/ioc%20checker%20terminal%20output2.jpeg)

### 🔹 Output 3
![Output3](Output%20Images/ioc%20checker%20terminal%20output3.jpeg)
  
## Disclaimer
This tool is built for educational and SOC training purposes only.
API key required — get a free key at virustotal.com
