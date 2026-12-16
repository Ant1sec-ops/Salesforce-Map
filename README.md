# Salesforce-Map (Community Edition)

**Advanced Salesforce Aura GraphQL & SOQL Security Auditor**

`Salesforce-Map` is a community-driven security assessment tool designed for Salesforce Experience Cloud portals and Lightning Experience instances. It automates object discovery, tests for Broken Object Level Authorization (BOLA) via GraphQL, probes for SOQL injection vectors, and generates comprehensive HTML/PDF security reports.

> **Disclaimer:** This tool is intended for **educational purposes and authorized security assessments only**. The author assumes no responsibility for unauthorized use, data loss, or legal consequences. No guarantee of completeness or accuracy is provided.

---

## Banner

![Salesforce-Map Banner](banner.png)

*(Replace `banner.png` with your uploaded banner image path in the repository)*

---

## Features

- **Cloudflare & WAF Evasion:** Uses `curl_cffi` to impersonate Firefox TLS/HTTP2 fingerprints and forces HTTP/1.1 to prevent protocol errors.
- **WAF Fingerprinting:** Automatically probes the target and identifies WAFs (e.g., Cloudflare, Akamai) using `wafw00f`.
- **Dual-Mode Testing:** Supports both **GraphQL** (`executeGraphQL`) and **SOQL** injection testing.
- **Object Enumeration:** Dynamically retrieves accessible Salesforce objects via `HostConfigController` or uses a custom object list.
- **Risk Prioritization:** Automatically classifies findings as **CRITICAL** (data exposed), **HIGH**, or **MEDIUM** (schema exposed, 0 records).
- **Data Dumping:** Extracts records from vulnerable objects and saves them as JSON files.
- **PoC Generation:** Saves exact `cURL` commands for every vulnerable object for manual verification in Burp Suite.
- **Rich Reporting:** Generates prioritized HTML or PDF reports with OWASP/MITRE references and remediation advice.

---

## Installation

### 1. Clone the Repository
```bash
git clone https://github.com/yourusername/Salesforce-Map.git
cd Salesforce-Map
```

### 2. Install Python Dependencies
```bash
pip install -r requirements.txt
```

### 3. Install `wafw00f` (for WAF detection)
```bash
pip install wafw00f
```

*(Optional for PDF generation)*
```bash
pip install weasyprint
```

---

## Project Structure

```text
Salesforce-Map/
├── core/
│   ├── __init__.py
│   ├── auditor.py
│   ├── client.py
│   └── reporter.py
├── .gitignore
├── LICENSE
├── README.md
├── banner.png
├── requirements.txt
└── salesforce-map.py
```

---

## Usage Guide

### Basic Usage

```bash
python3 salesforce-map.py -r req.sh --proxy http://127.0.0.1:8080
```
When run without mode/type flags, the tool will interactively prompt you.

### Flags Reference

| Flag | Description |
| :--- | :--- |
| `-r, --request` | **Required.** Path to raw cURL request file (captured from Burp/browser). |
| `-l, --list` | Path to a text file containing object names (one per line). |
| `--proxy` | Proxy server (e.g., `http://127.0.0.1:8080` for Burp Suite). |
| `--mode` | Test mode: `graphql`, `soql`, or `both`. |
| `--object` | Target a single specific object (e.g., `Account`). |
| `--type` | Filter objects: `custom`, `standard`, or `both`. |
| `--object-limit` | Limit the number of objects to test (e.g., `10`). |
| `--dump` | Enable data dumping for vulnerable objects. |
| `--records-limit` | Number of records to dump per object (e.g., `10`, `50`, or `all`). |
| `--output` | Folder to save dumped JSON files (default: `results`). |
| `--report-type` | Report format: `html` (default) or `pdf`. |

---

## Examples

### 1. Scan Custom Objects (GraphQL) with Dumping
```bash
python3 salesforce-map.py -r req.sh --proxy http://127.0.0.1:8080 --mode graphql --type custom --dump --records-limit 50 --report-type html
```
*   **Output Report:** `report_graphql_custom.html`

### 2. Test a Single Specific Object
```bash
python3 salesforce-map.py -r req.sh --proxy http://127.0.0.1:8080 --object Application__c --mode graphql --dump --records-limit 5
```

### 3. Test a Custom List of Objects from a File
Create `objects.txt`:
```text
Application__c
Registration__c
User
Account
```
Run:
```bash
python3 salesforce-map.py -r req.sh --proxy http://127.0.0.1:8080 -l objects.txt --type both --mode graphql --dump --report-type pdf
```

### 4. Full Audit (GraphQL + SOQL) on Standard Objects
```bash
python3 salesforce-map.py -r req.sh --mode both --type standard --object-limit 20 --dump
```

---

## Sample Output (Dummy Data)

### Console Output
```text
   [ Salesforce-Map Security Engine ]   
Author: Subhash Paudel
Edition: Community Edition
Version: 2.6.0
------------------------------------------------------------

[*] Probing Target WAF via wafw00f...
    WAF Detected: Cloudflare (Active)

[?] Select Test Mode:
  1. GraphQL Only
  2. SOQL Only
  3. Both
Enter choice (default: 3): 3

[?] Select Object Type:
  1. Custom
  2. Standard
  3. Both
Enter choice (default: 3): 1

[*] Enumerating all objects...
[+] Found 45 custom objects (Filtered from 139 total).

[*] Starting Audit (Mode: both, Type: custom)...
    [1/45] Testing Application__c... [GraphQL: VULNERABLE] [SOQL: Secure]
    [2/45] Testing Benefit__c... [GraphQL: SCHEMA EXPOSED] [SOQL: Secure]
    [3/45] Testing Legal_Outcome__c... [GraphQL: VULNERABLE] [SOQL: Secure]
    ...

================================================================================
 EXECUTIVE SUMMARY 
================================================================================
[+] Total Objects Found Vulnerable: 2
[+] Total Records Exposed: 15

Breakdown by Mode:
    - GraphQL Data Exposure (CRITICAL): 2
    - GraphQL Schema Exposure (MEDIUM): 43
    - SOQL Injection (CRITICAL): 0

================================================================================
 FINAL ASSESSMENT RESULTS 
================================================================================
+-----------------------+---------+-----------------------------+---------+----------+
| Object Name           | Type    | Status                      | Records | Risk     |
+=======================+=========+=============================+=========+==========+
| Application__c        | GraphQL | VULNERABLE                  | 10      | CRITICAL |
+-----------------------+---------+-----------------------------+---------+----------+
| Legal_Outcome__c      | GraphQL | VULNERABLE                  | 5       | CRITICAL |
+-----------------------+---------+-----------------------------+---------+----------+
| Benefit__c            | GraphQL | SCHEMA EXPOSED (0 records)  | 0       | MEDIUM   |
+-----------------------+---------+-----------------------------+---------+----------+

[+] Report saved to: report_both_custom.html
[+] Vulnerable Objects list saved to: vulnerable_objects.txt
[+] cURL PoC commands saved to: curl_requests/
[+] Dumped Data saved to: results/
```

### Dummy Report Summary
The generated `report_both_custom.html` includes:
*   **Overall Risk Summary:** `Critical: 2 | High: 0 | Medium: 43 | Total: 45`
*   **Findings Table:** Prioritized with dark-red CRITICAL rows for `Application__c` and `Legal_Outcome__c`.
*   **Remediation & References:** Mapped to OWASP API1:2023 (BOLA) and MITRE CWE-639.

### Dummy cURL File (`curl_requests/Application__c_graphql_curl.txt`)
```bash
curl -X POST 'https://dummy.force.com/portal/s/sfsites/aura?r=16&aura.ApexAction.execute=1' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -H 'Cookie: sid=00D...' \
  --data 'message=...&aura.context=...&aura.token=...'
```

---

## How It Works

1. **Capture Request:** Log into the portal, capture a `POST /aura` request in Burp, save as `req.sh`.
2. **WAF Detection:** Uses `wafw00f` to identify protection layers.
3. **Enumeration:** Calls `HostConfigController/ACTION$getConfigData` to list all accessible objects.
4. **Testing:** Sends GraphQL queries (`executeGraphQL`) or SOQL probes via `ApexActionController`.
5. **Dumping:** Extracts records via `SelectableListDataProviderController/ACTION$getItems`.
6. **Reporting:** Generates a prioritized HTML/PDF report with PoC commands.

---

## Author

**Subhash Paudel**

---

## Disclaimer

**Educational Purposes Only.** This tool is provided "as is", without warranty of any kind. The author is not responsible for any misuse, damage, or legal issues arising from its use. Only test systems you own or have explicit written permission to test. No guarantee is provided regarding the accuracy, completeness, or reliability of the results.
