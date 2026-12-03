# 🛡️ OSINT, External Attack Surface Management (EASM) & Digital Risk Protection Suite

An automated Open-Source Intelligence (OSINT), External Attack Surface Management (EASM), and Digital Risk Protection (DRP) framework built inside **Kali Linux** using **Python 3**. 

Designed for threat intelligence analysts, brand protection teams, and security researchers to automate passive reconnaissance, detect brand impersonation, monitor regulatory alerts, and export structured CSV/Markdown evidence logs.

---

## 🚀 Core Reconnaissance & Threat Intelligence Modules

### 1. `active_subdomain_mapper.py` — Passive EASM Subdomain & Asset Mapper
* **Capabilities:** Silently queries public Certificate Transparency (CT) ledgers (`crt.sh`) to enumerate active corporate subdomains (APIs, VPN gateways, mail servers, and staging nodes) without sending direct probe packets to target firewalls.
* **Output:** Generates a clean, timestamped infrastructure inventory (`threat_intel_reports/subdomain_asset_map.txt`).

### 2. `typosquat_brand_monitor.py` — Digital Risk Protection (DRP) Lookalike Detector
* **Capabilities:** Generates high-risk domain permutations (character omissions, adjacent transpositions, visual homoglyphs, phishing keywords, and alternate TLDs) and performs passive DNS resolution to detect active lookalike domains.
* **Output:** Exports active domain hits, resolved IPs, and triage risk ratings to `threat_intel_reports/typosquat_brand_audit.csv`.

### 3. `social_media_hunter.py` — Cross-Platform OSINT & Brand Impersonation Harvester
* **Capabilities:** Automates digital footprint sweeps across public social platforms to identify target aliases and unauthorized brand handles.
* **Output:** Compiles verified profile URLs, UTC timestamps, and investigative risk notes into structured CSV evidence logs.

### 4. `cdsco_monitor.py` — Regulatory & Pharmaceutical Supply Chain Intelligence
* **Capabilities:** Utilizes session-state cookie replication (`JSESSIONID`) and custom User-Agent headers to extract hidden alphanumeric batch vectors (e.g., `Batch: SID2041A`) from unstructured public regulatory PDFs.
* **Output:** Dual-reporting pipeline generating both CSV audit logs and Markdown executive threat summaries.

---

## 🛠️ Deployment Stack
* **Environment:** Kali Linux (Isolated Recon & Extraction Lab)
* **Core Language:** Python 3 (`urllib`, `socket`, `csv`, `json`, `requests`, `BeautifulSoup4`, `PyPDF`)
* **Reporting Formats:** Structured CSV Evidence Matrices & Markdown Executive Summaries

---

## 📊 Sample Output Preview (`typosquat_brand_audit.csv`)

```csv
Timestamp_UTC,Protected_Brand,Lookalike_Domain,Status,Resolved_IP,Risk_Assessment
2026-12-03 03:09:02 UTC,cipla.com,cilpa.com,ACTIVE_DNS,185.53.179.145,High - Potential Brand Impersonation / Phishing Vector
2026-12-03 03:09:02 UTC,cipla.com,cipl.com,ACTIVE_DNS,103.224.182.246,High - Potential Brand Impersonation / Phishing Vector
```

---

## ⚠️ Ethical Use & Disclaimer
All modules in this repository rely strictly on **passive open-source intelligence (OSINT)** and public DNS/Certificate Transparency records. Intended solely for authorized security research, defensive brand protection, and educational use.
