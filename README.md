# Salesforce-Map (Community Edition)

> **Advanced Salesforce Aura GraphQL & SOQL Security Auditor**

Salesforce-Map is a community-driven security assessment tool designed for Salesforce Experience Cloud portals and Lightning Experience instances. It automates object discovery, tests for Broken Object Level Authorization (BOLA) via GraphQL, probes for SOQL injection vectors, and generates comprehensive HTML/PDF security reports.

![Salesforce-Map banner](https://raw.githubusercontent.com/Ant1sec-ops/Salesforce-Map/main/salesforcemap-banner.png)

> ⚠️ **Disclaimer:** This tool is intended for educational purposes and authorized security assessments only. The author assumes no responsibility for unauthorized use, data loss, or legal consequences. No guarantee of completeness or accuracy is provided.

---

## Features

- **Dual-Mode Testing** — Supports both GraphQL (`executeGraphQL`) and SOQL injection testing.
- **WAF Fingerprinting** — Identifies WAFs (e.g. Cloudflare, Akamai) using `wafw00f`.
- **Object Enumeration** — Dynamically retrieves accessible Salesforce objects via `HostConfigController`, or uses a custom object list.
- **Risk Prioritization** — Classifies findings as `CRITICAL` (data exposed), `HIGH`, or `MEDIUM` (schema exposed, 0 records).
- **Data Dumping** — Extracts records from vulnerable objects and saves them as JSON files.
- **PoC Generation** — Saves exact cURL commands for every vulnerable object for manual verification in Burp Suite.
- **Rich Reporting** — Generates prioritized HTML or PDF reports with OWASP/MITRE references and remediation advice.
- **URL Mode** — Run against a target URL directly without requiring a request file.
- **Unauthenticated Mode** — Test guest-accessible Aura endpoints with `--no-auth`.

---

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/Ant1sec-ops/Salesforce-Map.git
cd Salesforce-Map
```

### 2. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 3. Install wafw00f (for WAF detection)

```bash
pip install wafw00f
```

### 4. (Optional) Install weasyprint for PDF generation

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

## Usage

### Basic usage (authenticated)

```bash
python3 salesforce-map.py -r req.sh --proxy http://127.0.0.1:8080
```

When run without mode/type flags, the tool will interactively prompt you.

### Basic usage (URL mode / guest)

```bash
python3 salesforce-map.py -u https://example.my.site.com --no-auth --mode both --type custom --object-limit 10 --report-type html
```

---

## Flags Reference

| Flag | Description |
| --- | --- |
| `-r`, `--request` | Path to raw cURL request file (captured from Burp/browser). |
| `-u`, `--url` | Target Salesforce Experience Cloud URL (guest mode). |
| `--no-auth` | Run without authentication (uses guest context). |
| `-l`, `--list` | Path to a text file containing object names (one per line). |
| `--proxy` | Proxy server (e.g. `http://127.0.0.1:8080` for Burp Suite). |
| `--mode` | Test mode: `graphql`, `soql`, or `both`. |
| `--object` | Target a single specific object (e.g. `secret_c`). |
| `--type` | Filter objects: `custom`, `standard`, or `both`. |
| `--object-limit` | Limit the number of objects to test (e.g. `10`). |
| `--dump` | Enable data dumping for vulnerable objects. |
| `--records-limit` | Number of records to dump per object (e.g. `10`, `50`, or `all`). |
| `--output` | Folder to save dumped JSON files (default: `results`). |
| `--report-type` | Report format: `html` (default) or `pdf`. |

---

## Examples

### 1. Scan custom objects (GraphQL) with dumping

```bash
python3 salesforce-map.py -r req.sh --proxy http://127.0.0.1:8080 --mode graphql --type custom --dump --records-limit 50 --report-type html
```

Output report: `report_graphql_custom.html`

### 2. Test a single specific object

```bash
python3 salesforce-map.py -r req.sh --proxy http://127.0.0.1:8080 --object secret_c --mode graphql --dump --records-limit 5
```

### 3. Test a custom list of objects from a file

Create `objects.txt`:

```text
secret_c
apikey_c
token_c
User
Account
```

Run:

```bash
python3 salesforce-map.py -r req.sh --proxy http://127.0.0.1:8080 -l objects.txt --type both --mode graphql --dump --report-type pdf
```

### 4. Full audit (GraphQL + SOQL) on standard objects

```bash
python3 salesforce-map.py -r req.sh --mode both --type standard --object-limit 20 --dump
```

### 5. URL mode with guest context

```bash
python3 salesforce-map.py -u https://example.my.site.com --no-auth --mode graphql --type custom --object-limit 5 --report-type html
```

### 6. Single object via URL mode

```bash
python3 salesforce-map.py -u https://example.my.site.com --no-auth --object secret_c --mode both --dump --records-limit 10
```

---

## Sample Output (Dummy Data)

### Console output

```text
   [ Salesforce-Map Security Engine ]
Author: Subhash Paudel
Edition: Community Edition
Version: 2.8.0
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
    [1/45] Testing secret_c... [GraphQL: VULNERABLE] [SOQL: Secure]
    [2/45] Testing apikey_c... [GraphQL: SCHEMA EXPOSED] [SOQL: Secure]
    [3/45] Testing token_c... [GraphQL: VULNERABLE] [SOQL: Secure]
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
| secret_c              | GraphQL | VULNERABLE                  | 10      | CRITICAL |
+-----------------------+---------+-----------------------------+---------+----------+
| token_c               | GraphQL | VULNERABLE                  | 5       | CRITICAL |
+-----------------------+---------+-----------------------------+---------+----------+
| apikey_c              | GraphQL | SCHEMA EXPOSED (0 records)  | 0       | MEDIUM   |
+-----------------------+---------+-----------------------------+---------+----------+

[+] Report saved to: report_both_custom.html
[+] Vulnerable Objects list saved to: vulnerable_objects.txt
[+] cURL PoC commands saved to: curl_requests/
[+] Dumped Data saved to: results/
```

### Report summary

The generated `report_both_custom.html` includes:

- **Overall Risk Summary:** Critical: 2 | High: 0 | Medium: 43 | Total: 45
- **Findings Table:** Prioritized with dark-red `CRITICAL` rows for `secret_c` and `token_c`.
- **Remediation & References:** Mapped to OWASP API1:2023 (BOLA) and MITRE CWE-639.

### Dummy cURL file (`curl_requests/secret_c_graphql_curl.txt`)

```bash
curl -X POST 'https://dummy.force.com/portal/s/sfsites/aura?r=16&aura.ApexAction.execute=1' \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -H 'Cookie: sid=00D...' \
  --data 'message=...&aura.context=...&aura.token=...'
```

---

## How It Works

1. **Capture request (or use URL mode)** — Log into the portal, capture a `POST /aura` request in Burp, save as `req.sh`. Alternatively, use `-u` for guest testing.
2. **WAF detection** — Uses `wafw00f` to identify protection layers.
3. **Enumeration** — Calls `HostConfigController/ACTION$getConfigData` to list all accessible objects.
4. **Testing** — Sends GraphQL queries (`executeGraphQL`) or SOQL probes via `ApexActionController`.
5. **Dumping** — Extracts records via `SelectableListDataProviderController/ACTION$getItems`.
6. **Reporting** — Generates a prioritized HTML/PDF report with PoC commands.

---

## Author

**Subhash Paudel**

---

## Disclaimer

**Educational Purposes Only.** This tool is provided "as is", without warranty of any kind. The author is not responsible for any misuse, damage, or legal issues arising from its use. Only test systems you own or have explicit written permission to test. No guarantee is provided regarding the accuracy, completeness, or reliability of the results.
