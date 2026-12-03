import os
import csv
import socket
from datetime import datetime

REPORT_DIR = "threat_intel_reports"
CSV_FILE = f"{REPORT_DIR}/typosquat_brand_audit.csv"

def generate_permutations(domain):
    """Generates common typosquatting and brand impersonation domain variants."""
    if "." not in domain:
        return []
    
    name, tld = domain.split(".", 1)
    variants = set()

    # 1. Missing character (Omission)
    for i in range(len(name)):
        variants.add(f"{name[:i]}{name[i+1:]}.{tld}")

    # 2. Adjacent character swap (Transposition)
    for i in range(len(name) - 1):
        swapped = list(name)
        swapped[i], swapped[i+1] = swapped[i+1], swapped[i]
        variants.add(f"{''.join(swapped)}.{tld}")

    # 3. Common homoglyph / visual lookalike substitutions
    homoglyphs = {'o': '0', 'i': '1', 'l': '1', 'a': '4', 'e': '3', 's': '5'}
    for i, char in enumerate(name):
        if char in homoglyphs:
            variants.add(f"{name[:i]}{homoglyphs[char]}{name[i+1:]}.{tld}")

    # 4. High-risk phishing prefixes, suffixes, and alternate TLDs
    keywords = ["login", "secure", "verify", "support", "portal", "pharma", "india"]
    for kw in keywords:
        variants.add(f"{name}-{kw}.{tld}")
        variants.add(f"{kw}-{name}.{tld}")

    alt_tlds = ["com", "co", "net", "org", "in", "co.in", "online", "site"]
    for alt in alt_tlds:
        if alt != tld:
            variants.add(f"{name}.{alt}")

    variants.discard(domain)
    return sorted(variants)

def check_dns_resolution(domain):
    """Passively resolves domain via DNS to detect active infrastructure."""
    try:
        ip_address = socket.gethostbyname(domain)
        return True, ip_address
    except socket.gaierror:
        return False, "Unregistered / No DNS A-Record"

def run_brand_monitor(target_domain):
    print("\n=======================================================")
    print("   DIGITAL RISK PROTECTION - TYPOSQUAT BRAND MONITOR   ")
    print("=======================================================")
    print(f"[+] Generating lookalike permutations for: {target_domain}")

    os.makedirs(REPORT_DIR, exist_ok=True)
    candidates = generate_permutations(target_domain)
    print(f"[+] Testing {len(candidates)} high-risk brand permutations via DNS...\n")

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
    active_findings = []

    for candidate in candidates:
        is_active, ip_info = check_dns_resolution(candidate)
        if is_active:
            print(f"  [ALERT] Active Lookalike Found: {candidate} -> IP: {ip_info}")
            active_findings.append([
                timestamp,
                target_domain,
                candidate,
                "ACTIVE_DNS",
                ip_info,
                "High - Potential Brand Impersonation / Phishing Vector"
            ])

    # Save structured CSV evidence report
    with open(CSV_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "Timestamp_UTC",
            "Protected_Brand",
            "Lookalike_Domain",
            "Status",
            "Resolved_IP",
            "Risk_Assessment"
        ])
        if active_findings:
            writer.writerows(active_findings)
        else:
            writer.writerow([
                timestamp,
                target_domain,
                "None Detected",
                "CLEAR",
                "N/A",
                "No active typosquatting domains resolved"
            ])

    print(f"\n[✓] Scan Complete. Found {len(active_findings)} active lookalike domain(s).")
    print(f"[✓] CSV Evidence Matrix saved to: {CSV_FILE}")
    print("=======================================================\n")

if __name__ == "__main__":
    # Test on a public pharmaceutical brand domain
    run_brand_monitor("cipla.com")
