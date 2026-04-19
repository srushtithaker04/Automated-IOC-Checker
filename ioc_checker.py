import requests
import time
from config import API_KEY
from datetime import datetime

BASE_URL = "https://www.virustotal.com/api/v3"

HEADERS = {
    "x-apikey": API_KEY
}

report_lines = []

def log(text):
    print(text)
    report_lines.append(text)

def check_ip(ip):
    log(f"\n{'='*50}")
    log(f"[IP] Checking: {ip}")
    response = requests.get(f"{BASE_URL}/ip_addresses/{ip}", headers=HEADERS)
    if response.status_code == 200:
        data = response.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]
        reputation = data["data"]["attributes"].get("reputation", "N/A")
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        log(f"    Reputation Score : {reputation}")
        log(f"    Malicious        : {malicious}")
        log(f"    Suspicious       : {suspicious}")
        log(f"    Harmless         : {harmless}")
        if malicious > 0:
            log(f"    ⚠️  VERDICT: MALICIOUS")
        elif suspicious > 0:
            log(f"    ⚠️  VERDICT: SUSPICIOUS")
        else:
            log(f"    ✅ VERDICT: CLEAN")
    else:
        log(f"    ❌ Error: {response.status_code}")

def check_domain(domain):
    log(f"\n{'='*50}")
    log(f"[DOMAIN] Checking: {domain}")
    response = requests.get(f"{BASE_URL}/domains/{domain}", headers=HEADERS)
    if response.status_code == 200:
        data = response.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        categories = data["data"]["attributes"].get("categories", {})
        log(f"    Malicious        : {malicious}")
        log(f"    Suspicious       : {suspicious}")
        log(f"    Harmless         : {harmless}")
        if categories:
            log(f"    Categories       : {', '.join(set(categories.values()))}")
        if malicious > 0:
            log(f"    ⚠️  VERDICT: MALICIOUS")
        elif suspicious > 0:
            log(f"    ⚠️  VERDICT: SUSPICIOUS")
        else:
            log(f"    ✅ VERDICT: CLEAN")
    else:
        log(f"    ❌ Error: {response.status_code}")

def check_hash(file_hash):
    log(f"\n{'='*50}")
    log(f"[HASH] Checking: {file_hash}")
    response = requests.get(f"{BASE_URL}/files/{file_hash}", headers=HEADERS)
    if response.status_code == 200:
        data = response.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        file_type = data["data"]["attributes"].get("type_description", "Unknown")
        file_name = data["data"]["attributes"].get("meaningful_name", "Unknown")
        log(f"    File Name        : {file_name}")
        log(f"    File Type        : {file_type}")
        log(f"    Malicious        : {malicious}")
        log(f"    Suspicious       : {suspicious}")
        log(f"    Harmless         : {harmless}")
        if malicious > 0:
            log(f"    ⚠️  VERDICT: MALICIOUS")
        elif suspicious > 0:
            log(f"    ⚠️  VERDICT: SUSPICIOUS")
        else:
            log(f"    ✅ VERDICT: CLEAN")
    elif response.status_code == 404:
        log(f"    ℹ️  Hash not found in VirusTotal database")
    else:
        log(f"    ❌ Error: {response.status_code}")

def detect_ioc_type(ioc):
    ioc = ioc.strip()
    # Hash detection - MD5 (32), SHA1 (40), SHA256 (64)
    if len(ioc) in [32, 40, 64] and all(c in "0123456789abcdefABCDEF" for c in ioc):
        return "hash"
    # Basic IP detection
    parts = ioc.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return "ip"
    # Default to domain
    return "domain"

def run_checker():
    log("="*50)
    log("     AUTOMATED IOC CHECKER — VirusTotal API")
    log(f"     Report Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    log("="*50)

    with open("iocs.txt", "r") as f:
        iocs = [line.strip() for line in f if line.strip()]

    log(f"\n[*] Total IOCs to check: {len(iocs)}")

    for ioc in iocs:
        ioc_type = detect_ioc_type(ioc)
        if ioc_type == "ip":
            check_ip(ioc)
        elif ioc_type == "domain":
            check_domain(ioc)
        elif ioc_type == "hash":
            check_hash(ioc)
        # Free API = 4 requests/min, so wait 16 seconds between each
        time.sleep(16)

    log(f"\n{'='*50}")
    log("     SCAN COMPLETE")
    log("="*50)

    with open("report.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(report_lines))

    print("\n[✅] Report saved to report.txt")

if __name__ == "__main__":
    run_checker()