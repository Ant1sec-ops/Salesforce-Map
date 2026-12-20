#!/usr/bin/env python3
"""
Author: Subhash Paudel
Tool: Salesforce-Map - Community Edition
Description: Advanced Salesforce Aura GraphQL & SOQL Security Auditor
"""

import argparse
import json
import os
import re
import sys
import time
import urllib.parse
from colorama import init, Fore, Style
from tabulate import tabulate
from core.client import AuraClient
from core.auditor import Auditor
from core.reporter import generate_report

init(autoreset=True)

DARK_RED = '\033[31m' 

def print_banner():
    banner = f"""
{Fore.CYAN}{Style.BRIGHT}
   [ Salesforce-Map Security Engine ]   
{Style.RESET_ALL}
{Fore.YELLOW}Author:{Style.RESET_ALL} {Style.BRIGHT}Subhash Paudel{Style.RESET_ALL}
{Fore.YELLOW}Edition:{Style.RESET_ALL} Community Edition
{Fore.YELLOW}Version:{Style.RESET_ALL} 2.7.0
{Fore.CYAN}{'-' * 60}{Style.RESET_ALL}
    """
    print(banner)

def parse_req(file_path):
    with open(file_path, 'r') as f:
        content = f.read()
    url_match = re.search(r"curl\s+'([^']+)'", content)
    url = url_match.group(1).split('?')[0] if url_match else None
    cookie_match = re.search(r"-H\s+'Cookie:\s*([^']+)'", content, re.IGNORECASE)
    cookie = cookie_match.group(1).strip().replace('\\u0021', '!') if cookie_match else None
    body_match = re.search(r"--data-raw\s+'([^']+)'", content)
    body = body_match.group(1) if body_match else ""
    parsed_body = urllib.parse.parse_qs(body)
    context = parsed_body.get('aura.context', [''])[0]
    token = parsed_body.get('aura.token', [''])[0]
    return url, cookie, context, token

def main():
    print_banner()

    parser = argparse.ArgumentParser(
        description=f"{Style.BRIGHT}{Fore.CYAN}Salesforce-Map{Style.RESET_ALL} - Community Edition",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("-r", "--request", required=False, help="Path to raw cURL request file")
    parser.add_argument("--no-auth", action="store_true", help="Test without authentication (guest mode)")
    parser.add_argument("-l", "--list", help="Path to text file with objects (one per line)")
    parser.add_argument("--proxy", help="Proxy server (e.g., http://127.0.0.1:8080)")
    parser.add_argument("--mode", choices=['graphql', 'soql', 'both'], help="Test mode")
    parser.add_argument("--object", help="Specific object to test")
    parser.add_argument("--type", choices=['custom', 'standard', 'both'], help="Object type filter")
    parser.add_argument("--object-limit", type=int, help="Limit the number of objects to test")
    parser.add_argument("--dump", action="store_true", help="Enable data dumping for vulnerable objects")
    parser.add_argument("--records-limit", default="10", help="Number of records to dump (default: 10, or 'all')")
    parser.add_argument("--output", default="results", help="Folder to save dumped JSON files (default: results)")
    parser.add_argument("--report-type", choices=['html', 'pdf'], default='html', help="Report output format (default: html)")
    args = parser.parse_args()

    # Handle authentication vs unauthenticated mode
    if args.no_auth:
        print(f"{Fore.YELLOW}[!] Running in UNAUTHENTICATED (Guest) mode.{Style.RESET_ALL}")
        if not args.request:
            print(f"{Fore.RED}[-] For --no-auth, you must provide -r req.sh to get the target URL and context.{Style.RESET_ALL}")
            sys.exit(1)
        url, _, context, _ = parse_req(args.request)
        if not url or not context:
            print(f"{Fore.RED}[-] Failed to parse URL or context from req.sh{Style.RESET_ALL}")
            sys.exit(1)
        cookie = None
        token = "undefined"  # Aura guest token
    else:
        if not args.request:
            print(f"{Fore.RED}[-] Error: -r/--request is required unless --no-auth is used.{Style.RESET_ALL}")
            sys.exit(1)
        url, cookie, context, token = parse_req(args.request)
        if not all([url, cookie, context, token]):
            print(f"{Fore.RED}[-] Failed to parse required fields from req.sh{Style.RESET_ALL}")
            sys.exit(1)

    client = AuraClient(url, context, token, cookie, proxy=args.proxy)
    auditor = Auditor(client)

    print(f"{Fore.CYAN}[*] Probing Target WAF via wafw00f...{Style.RESET_ALL}")
    waf = client.detect_waf()
    waf_color = Fore.RED if waf['name'] != "None Detected" else Fore.GREEN
    print(f"    {Fore.YELLOW}WAF Detected:{Style.RESET_ALL} {waf_color}{waf['name']} ({waf['status']}){Style.RESET_ALL}\n")

    mode = args.mode
    if not mode:
        print(f"{Fore.YELLOW}[?] Select Test Mode:{Style.RESET_ALL}")
        print("  1. GraphQL Only\n  2. SOQL Only\n  3. Both")
        choice = input(f"{Fore.CYAN}Enter choice (default: 3): {Style.RESET_ALL}").strip()
        mode = {'1': 'graphql', '2': 'soql', '3': 'both'}.get(choice, 'both')

    obj_type = args.type
    if not obj_type:
        print(f"\n{Fore.YELLOW}[?] Select Object Type:{Style.RESET_ALL}")
        print("  1. Custom\n  2. Standard\n  3. Both")
        type_choice = input(f"{Fore.CYAN}Enter choice (default: 3): {Style.RESET_ALL}").strip()
        obj_type = {'1': 'custom', '2': 'standard', '3': 'both'}.get(type_choice, 'both')

    if args.object:
        targets = [args.object]
        print(f"\n{Fore.CYAN}[+] Targeting single object: {args.object}{Style.RESET_ALL}")
    elif args.list:
        try:
            with open(args.list, 'r') as f:
                targets = [line.strip() for line in f if line.strip()]
            print(f"\n{Fore.CYAN}[+] Loaded {len(targets)} objects from {args.list}{Style.RESET_ALL}")
            if obj_type == 'custom':
                targets = [o for o in targets if o.endswith('__c')]
            elif obj_type == 'standard':
                targets = [o for o in targets if not o.endswith('__c')]
            print(f"{Fore.GREEN}[+] Filtered down to {len(targets)} {obj_type} objects.{Style.RESET_ALL}")
        except FileNotFoundError:
            print(f"{Fore.RED}[-] Error: File '{args.list}' not found.{Style.RESET_ALL}")
            sys.exit(1)
    else:
        print(f"\n{Fore.CYAN}[*] Enumerating all objects...{Style.RESET_ALL}")
        targets = auditor.get_all_objects()
        if not targets:
            print(f"{Fore.YELLOW}[-] Could not retrieve objects. Using fallback list.{Style.RESET_ALL}")
            targets = ["User", "Account", "Contact", "Application__c", "Registration__c"]
        
        original_count = len(targets)
        if obj_type == 'custom':
            targets = [o for o in targets if o.endswith('__c')]
        elif obj_type == 'standard':
            targets = [o for o in targets if not o.endswith('__c')]
        print(f"{Fore.GREEN}[+] Found {len(targets)} {obj_type} objects (Filtered from {original_count} total).{Style.RESET_ALL}")

    if args.object_limit and len(targets) > args.object_limit:
        print(f"{Fore.YELLOW}[!] Limiting audit to first {args.object_limit} objects (--object-limit){Style.RESET_ALL}")
        targets = targets[:args.object_limit]

    os.makedirs("curl_requests", exist_ok=True)
    
    print(f"\n{Fore.CYAN}[*] Starting Audit (Mode: {mode}, Type: {obj_type})...{Style.RESET_ALL}")
    if args.dump:
        print(f"{Fore.CYAN}[*] Data Dumping is ENABLED (Records: {args.records_limit}){Style.RESET_ALL}")
        os.makedirs(args.output, exist_ok=True)
    
    results = []
    table_data = []
    vulnerable_names = []
    
    stats = {
        "total_vulnerable_objects": 0,
        "total_exposed_records": 0,
        "graphql_exposed": 0,
        "graphql_schema": 0,
        "soql_exposed": 0
    }

    for i, obj in enumerate(targets, 1):
        if obj.startswith('Apex') or obj.startswith('Async'): continue
        
        print(f"    {Fore.CYAN}[{i}/{len(targets)}]{Style.RESET_ALL} Testing {Fore.YELLOW}{obj}{Style.RESET_ALL}...", end="", flush=True)
        time.sleep(0.3) 

        query_limit = 2000 if args.records_limit.lower() == 'all' else int(args.records_limit) if args.dump else 50

        # GraphQL Test
        if mode in ['graphql', 'both']:
            edges, error = auditor.test_graphql(obj, limit=query_limit)
            if edges is not None:
                count = len(edges)
                if count > 0:
                    status = "VULNERABLE"
                    risk = "CRITICAL"
                    stats["total_vulnerable_objects"] += 1
                    stats["total_exposed_records"] += count
                    stats["graphql_exposed"] += 1
                    print(f"{DARK_RED}[GraphQL: VULNERABLE]{Style.RESET_ALL}", end=" ")
                else:
                    status = "SCHEMA EXPOSED (0 records)"
                    risk = "MEDIUM"
                    stats["graphql_schema"] += 1
                    print(f"{Fore.YELLOW}[GraphQL: SCHEMA EXPOSED]{Style.RESET_ALL}", end=" ")
                
                if count > 0 and args.dump:
                    with open(os.path.join(args.output, f"{obj}_graphql.json"), "w") as f:
                        json.dump(edges, f, indent=2)
                
                poc = auditor.generate_poc(obj, "GraphQL")
                with open(f"curl_requests/{obj}_graphql_curl.txt", "w") as f:
                    f.write(poc)
                    
                results.append({"name": obj, "type": "GraphQL", "status": status, "count": count, "risk": risk, "poc": poc})
                table_data.append([obj, "GraphQL", status, count, risk])
                vulnerable_names.append(obj)
            else:
                print(f"{Fore.RED}[GraphQL: BLOCKED]{Style.RESET_ALL}", end=" ")

        # SOQL Test
        if mode in ['soql', 'both']:
            data, error = auditor.test_soql(obj, limit=query_limit)
            if data and data.get("actions"):
                status = "VULNERABLE"
                risk = "CRITICAL"
                stats["total_vulnerable_objects"] += 1
                stats["soql_exposed"] += 1
                print(f"{DARK_RED}[SOQL: Injection]{Style.RESET_ALL}", end=" ")
                poc = auditor.generate_poc(obj, "SOQL")
                with open(f"curl_requests/{obj}_soql_curl.txt", "w") as f:
                    f.write(poc)
                    
                results.append({"name": obj, "type": "SOQL", "status": status, "count": "N/A", "risk": risk, "poc": poc})
                table_data.append([obj, "SOQL", status, "N/A", risk])
                if obj not in vulnerable_names:
                    vulnerable_names.append(obj)
            else:
                print(f"{Fore.RED}[SOQL: Secure]{Style.RESET_ALL}", end=" ")

        print("") 

    risk_order = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3}
    results.sort(key=lambda x: risk_order.get(x['risk'], 4))
    table_data.sort(key=lambda x: risk_order.get(x[4], 4))

    report_filename = f"report_{mode}_{obj_type}.{args.report_type}"
    generated_file = generate_report(results, filename=report_filename, report_type=args.report_type)
    
    if vulnerable_names:
        with open("vulnerable_objects.txt", "w") as f:
            for name in sorted(list(set(vulnerable_names))):
                f.write(f"{name}\n")

    print("\n" + "="*80)
    print(f"{Fore.CYAN}{Style.BRIGHT} EXECUTIVE SUMMARY {Style.RESET_ALL}")
    print("="*80)
    
    print(f"{Fore.GREEN}[+] Total Objects Found Vulnerable: {Style.BRIGHT}{stats['total_vulnerable_objects']}{Style.RESET_ALL}")
    print(f"{Fore.GREEN}[+] Total Records Exposed: {Style.BRIGHT}{stats['total_exposed_records']}{Style.RESET_ALL}")
    
    print(f"\n{Fore.YELLOW}Breakdown by Mode:{Style.RESET_ALL}")
    if mode in ['graphql', 'both']:
        print(f"    - GraphQL Data Exposure (CRITICAL): {stats['graphql_exposed']}")
        print(f"    - GraphQL Schema Exposure (MEDIUM): {stats['graphql_schema']}")
    if mode in ['soql', 'both']:
        print(f"    - SOQL Injection (CRITICAL): {stats['soql_exposed']}")

    print("\n" + "="*80)
    print(f"{Fore.CYAN}{Style.BRIGHT} FINAL ASSESSMENT RESULTS {Style.RESET_ALL}")
    print("="*80)
    
    if not table_data:
        print(f"{Fore.GREEN}No vulnerabilities found.{Style.RESET_ALL}")
    else:
        formatted_table = []
        for row in table_data:
            obj, type_, status, count, risk = row
            if risk == "CRITICAL":
                risk_colored = f"{DARK_RED}{risk}{Style.RESET_ALL}"
                status_colored = f"{DARK_RED}{status}{Style.RESET_ALL}"
            elif risk == "HIGH":
                risk_colored = f"{Fore.RED}{risk}{Style.RESET_ALL}"
                status_colored = f"{Fore.RED}{status}{Style.RESET_ALL}"
            else:
                risk_colored = f"{Fore.YELLOW}{risk}{Style.RESET_ALL}"
                status_colored = f"{Fore.YELLOW}{status}{Style.RESET_ALL}"
                
            formatted_table.append([obj, type_, status_colored, count, risk_colored])

        headers = ["Object Name", "Type", "Status", "Records", "Risk"]
        print(tabulate(formatted_table, headers=headers, tablefmt="grid", stralign="left"))
        
        if generated_file:
            print(f"\n{Fore.GREEN}[+] Report saved to: {Style.BRIGHT}{generated_file}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[+] Vulnerable Objects list saved to: {Style.BRIGHT}vulnerable_objects.txt{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[+] cURL PoC commands saved to: {Style.BRIGHT}curl_requests/{Style.RESET_ALL}")
        
        if args.dump:
            print(f"{Fore.GREEN}[+] Dumped Data saved to: {Style.BRIGHT}{args.output}/{Style.RESET_ALL}")

        print(f"\n{Fore.CYAN}{Style.BRIGHT} EXAMPLE COMMANDS {Style.RESET_ALL}")
        print("="*80)
        print(f"{Fore.YELLOW}To re-run this exact scan in the future:{Style.RESET_ALL}")
        print(f"    python3 salesforce-map.py -r {args.request} --mode {mode} --type {obj_type} --report-type {args.report_type} {('--dump --records-limit ' + str(args.records_limit)) if args.dump else ''}\n")
        print(f"{Fore.YELLOW}To manually verify a finding in Burp Repeater:{Style.RESET_ALL}")
        print(f"    Copy the contents of '{Fore.CYAN}curl_requests/<ObjectName>_<Type>_curl.txt{Style.RESET_ALL}' and paste into Burp.")

if __name__ == "__main__":
    main()
