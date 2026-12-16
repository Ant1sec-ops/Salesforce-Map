# Salesforce-Map/core/reporter.py
# Author: Subhash Paudel
import os
import datetime
from jinja2 import Template

def generate_report(results, filename="report.html", report_type="html"):
    # Ensure results is not empty
    if not results:
        print("\033[91m[-] WARNING: No results passed to reporter. Generating empty report.\033[0m")
    
    critical_count = sum(1 for r in results if r.get('risk') == 'CRITICAL')
    high_count = sum(1 for r in results if r.get('risk') == 'HIGH')
    medium_count = sum(1 for r in results if r.get('risk') == 'MEDIUM')
    total_vulns = critical_count + high_count + medium_count

    # Enrich results with remediation and references
    enriched_results = []
    for r in results:
        r_copy = r.copy()
        if r_copy.get('type') in ['GraphQL', 'SOQL']:
            r_copy['remediation'] = (
                "1. Audit object and field-level permissions for the affected user profile.<br>"
                "2. Enforce Row-Level Security (Sharing Rules) to restrict records based on ownership.<br>"
                "3. Disable the <code>executeGraphQL</code> action on the Aura endpoint for Community profiles if not required.<br>"
                "4. Implement Apex CRUD/FLS checks if using custom controllers."
            )
            r_copy['references'] = (
                "<strong>OWASP API Security Top 10 2023:</strong> API1:2023 - Broken Object Level Authorization (BOLA)<br>"
                "<strong>MITRE CWE:</strong> CWE-639 - Authorization Bypass Through User-Controlled Key<br>"
                "<strong>Salesforce:</strong> UI API Access Controls (Setup > UI API Access Controls)"
            )
        else:
            r_copy['remediation'] = "N/A"
            r_copy['references'] = "N/A"
        enriched_results.append(r_copy)

    html_template = """
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <title>Salesforce-Map Security Report</title>
        <style>
            body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #f4f4f9; padding: 20px; color: #333; }
            h1 { color: #2c3e50; border-bottom: 2px solid #3498db; padding-bottom: 10px; }
            h2 { color: #2c3e50; margin-top: 30px; }
            .summary-box { display: flex; gap: 20px; margin-bottom: 30px; }
            .summary-card { padding: 15px 25px; border-radius: 8px; color: white; font-weight: bold; text-align: center; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
            .critical { background-color: #8B0000; }
            .high { background-color: #e74c3c; }
            .medium { background-color: #f1c40f; color: #333; }
            .total { background-color: #3498db; }
            table { width: 100%; border-collapse: collapse; margin-top: 20px; background: white; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
            th, td { border: 1px solid #ddd; padding: 12px; text-align: left; vertical-align: top; }
            th { background-color: #3498db; color: white; }
            tr:nth-child(even) { background-color: #f9f9f9; }
            .vuln-critical { color: #8B0000; font-weight: bold; }
            .vuln-high { color: #e74c3c; font-weight: bold; }
            .vuln-medium { color: #d4ac0d; font-weight: bold; }
            .remediation { font-size: 0.9em; color: #555; }
            .remediation code { background: #eee; padding: 2px 4px; border-radius: 3px; }
            .references { font-size: 0.85em; color: #777; margin-top: 5px; }
        </style>
    </head>
    <body>
        <h1>Salesforce-Map Assessment Report</h1>
        <p><strong>Author:</strong> Subhash Paudel</p>
        <p><strong>Target:</strong> {{ target_url }}</p>
        <p><strong>Date:</strong> {{ date }}</p>

        <h2>Overall Risk Summary</h2>
        <div class="summary-box">
            <div class="summary-card critical">Critical: {{ critical_count }}</div>
            <div class="summary-card high">High: {{ high_count }}</div>
            <div class="summary-card medium">Medium: {{ medium_count }}</div>
            <div class="summary-card total">Total: {{ total_vulns }}</div>
        </div>

        <h2>Detailed Findings (Prioritized)</h2>
        <table>
            <thead>
                <tr>
                    <th>Object Name</th>
                    <th>Type</th>
                    <th>Status</th>
                    <th>Records</th>
                    <th>Risk</th>
                    <th>Remediation & References</th>
                </tr>
            </thead>
            <tbody>
                {% for r in results %}
                <tr>
                    <td>{{ r.name }}</td>
                    <td>{{ r.type }}</td>
                    <td class="vuln-{{ r.risk|lower }}">{{ r.status }}</td>
                    <td>{{ r.count }}</td>
                    <td class="vuln-{{ r.risk|lower }}">{{ r.risk }}</td>
                    <td>
                        <div class="remediation">{{ r.remediation|safe }}</div>
                        <div class="references">{{ r.references|safe }}</div>
                    </td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
    </body>
    </html>
    """
    t = Template(html_template)
    html_content = t.render(
        results=enriched_results, 
        target_url="Salesforce Instance", 
        date=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        critical_count=critical_count,
        high_count=high_count,
        medium_count=medium_count,
        total_vulns=total_vulns
    )

    if report_type == "html":
        with open(filename, "w", encoding="utf-8") as f:
            f.write(html_content)
        return filename

    elif report_type == "pdf":
        try:
            from weasyprint import HTML
            HTML(string=html_content).write_pdf(filename)
            return filename
        except ImportError:
            print("\033[91m[-] WeasyPrint not installed. Saving as HTML instead.\033[0m")
            with open(filename.replace(".pdf", ".html"), "w", encoding="utf-8") as f:
                f.write(html_content)
            return filename.replace(".pdf", ".html")
        except Exception as e:
            print(f"\033[91m[-] Failed to generate PDF: {e}\033[0m")
            return None
