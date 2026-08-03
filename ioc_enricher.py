# ioc_enricher.py
import csv, requests, json, time
from datetime import datetime

# --- CONFIG: Get free API keys from these sites ---
# VirusTotal: https://www.virustotal.com/gui/join-us
# AbuseIPDB: https://www.abuseipdb.com/register
VT_API_KEY = "YOUR_VIRUSTOTAL_KEY_HERE"
ABUSE_API_KEY = "YOUR_ABUSEIPDB_KEY_HERE"

def check_virustotal(ip):
    if VT_API_KEY == "YOUR_VIRUSTOTAL_KEY_HERE":
        return "NO_KEY", "NO_KEY"
    url = f"https://www.virustotal.com/api/v3/ip-addresses/{ip}"
    headers = {"x-apikey": VT_API_KEY}
    try:
        resp = requests.get(url, headers=headers, timeout=10)
        if resp.status_code == 200:
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
            return stats.get("malicious", 0), stats.get("suspicious", 0)
        return f"ERR_{resp.status_code}", None
    except Exception as e:
        return f"EXC", str(e)

def check_abuseipdb(ip):
    if ABUSE_API_KEY == "YOUR_ABUSEIPDB_KEY_HERE":
        return "NO_KEY"
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": ABUSE_API_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    try:
        resp = requests.get(url, headers=headers, params=params, timeout=10)
        if resp.status_code == 200:
            return resp.json()["data"]["abuseConfidenceScore"]
        return f"ERR_{resp.status_code}"
    except Exception as e:
        return f"EXC"

def main():
    input_file = "input_iocs.csv"
    output_file = f"enriched_report_{datetime.now().strftime('%Y%m%d_%H%M')}.csv"
    
    # Create sample input if it doesn't exist
    try:
        with open(input_file, "r") as f:
            pass
    except FileNotFoundError:
        print(f"[INFO] Creating sample {input_file} with test IPs...")
        with open(input_file, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["indicator"])
            writer.writerow(["8.8.8.8"])
            writer.writerow(["1.1.1.1"])
            writer.writerow(["192.168.1.1"])
    
    with open(input_file, "r") as f, open(output_file, "w", newline="") as out:
        reader = csv.DictReader(f)
        writer = csv.DictWriter(out, fieldnames=["indicator","vt_malicious","vt_suspicious","abuse_score","checked_at"])
        writer.writeheader()
        
        for row in reader:
            ip = row["indicator"].strip()
            print(f"Checking {ip}...")
            mal, susp = check_virustotal(ip)
            abuse = check_abuseipdb(ip)
            writer.writerow({
                "indicator": ip,
                "vt_malicious": mal,
                "vt_suspicious": susp,
                "abuse_score": abuse,
                "checked_at": datetime.now().isoformat()
            })
            time.sleep(16)  # VT free tier: 4 lookups/min max
    
    print(f"[DONE] Report saved to: {output_file}")

if __name__ == "__main__":
    main()
