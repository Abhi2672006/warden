"""
report_generator.py  -  Stage 5: HTML Report Generator
========================================================
PURPOSE:
  Read final_report.json (the complete pipeline output) and generate
  a professional, colour-coded HTML report that can be opened in any
  browser and shown to a client or panelist.

HOW IT WORKS:
  1. Load final_report.json
  2. Sort findings by severity (CRITICAL with KEV first)
  3. Build HTML string with:
       - Executive summary card (totals at a glance)
       - Findings table (every port, colour-coded)
       - Detail cards (CVE list + incidents + fixes per port)
       - Attack chains section (step-by-step paths)
  4. Save as report.html

FILES:
  Input  : final_report.json
  Output : report.html

Run:    python report_generator.py
"""

import json
import datetime


# ===============================================================
# CONFIGURATION
# ===============================================================

INPUT_FILE  = "final_report.json"
OUTPUT_FILE = "report.html"

# Severity colours
SEV_COLOR = {
    "CRITICAL": "#e74c3c",   # red
    "HIGH":     "#e67e22",   # orange
    "MEDIUM":   "#f1c40f",   # yellow
    "LOW":      "#2ecc71",   # green
    "INFO":     "#95a5a6",   # grey
}

SEV_BG = {
    "CRITICAL": "#fdf0ef",
    "HIGH":     "#fef5ec",
    "MEDIUM":   "#fefdf0",
    "LOW":      "#effdf4",
    "INFO":     "#f4f4f4",
}


# ===============================================================
# HELPERS
# ===============================================================

def sev_badge(sev):
    color = SEV_COLOR.get(sev, "#999")
    return (f'<span style="background:{color};color:white;padding:3px 10px;'
            f'border-radius:12px;font-size:12px;font-weight:bold;">{sev}</span>')

def kev_badge():
    return ('<span style="background:#8e44ad;color:white;padding:3px 8px;'
            'border-radius:12px;font-size:11px;font-weight:bold;">'
            'ACTIVELY EXPLOITED</span>')

def chain_badge():
    return ('<span style="background:#2c3e50;color:white;padding:3px 8px;'
            'border-radius:12px;font-size:11px;">ATTACK CHAIN</span>')

def possible_badge():
    return ('<span style="background:#f39c12;color:white;padding:3px 8px;'
            'border-radius:12px;font-size:11px;font-weight:bold;" '
            'title="Product name matched but the exact vulnerable version/CVE was not confirmed -- may not actually apply.">'
            'POSSIBLE MATCH</span>')

def confirmed_badge():
    return ('<span style="background:#27ae60;color:white;padding:3px 8px;'
            'border-radius:12px;font-size:11px;font-weight:bold;">CONFIRMED</span>')


# ===============================================================
# EXECUTIVE SUMMARY SECTION
# ===============================================================

def build_summary(findings, chains, target, scan_time):
    total   = len(findings)
    crit    = sum(1 for f in findings if f.get("severity") == "CRITICAL")
    high    = sum(1 for f in findings if f.get("severity") == "HIGH")
    kev     = sum(f.get("known_exploited_count", 0) for f in findings)
    inc     = sum(len(f.get("incidents", [])) for f in findings)
    cve_tot = sum(len(f.get("cves", [])) for f in findings)

    return f"""
    <div class="summary-grid">
        <div class="summary-card" style="border-top:4px solid #e74c3c;">
            <div class="card-number" style="color:#e74c3c;">{crit}</div>
            <div class="card-label">Critical Findings</div>
        </div>
        <div class="summary-card" style="border-top:4px solid #e67e22;">
            <div class="card-number" style="color:#e67e22;">{high}</div>
            <div class="card-label">High Findings</div>
        </div>
        <div class="summary-card" style="border-top:4px solid #8e44ad;">
            <div class="card-number" style="color:#8e44ad;">{kev}</div>
            <div class="card-label">Actively Exploited (KEV)</div>
        </div>
        <div class="summary-card" style="border-top:4px solid #2980b9;">
            <div class="card-number" style="color:#2980b9;">{inc}</div>
            <div class="card-label">Real Incidents Linked</div>
        </div>
        <div class="summary-card" style="border-top:4px solid #2c3e50;">
            <div class="card-number" style="color:#2c3e50;">{len(chains)}</div>
            <div class="card-label">Attack Chains Detected</div>
        </div>
        <div class="summary-card" style="border-top:4px solid #27ae60;">
            <div class="card-number" style="color:#27ae60;">{cve_tot}</div>
            <div class="card-label">Total CVEs Found</div>
        </div>
    </div>
    <div class="meta-bar">
        <span>&#127745; <b>Target:</b> {target}</span>
        <span>&#128337; <b>Scan Time:</b> {scan_time}</span>
        <span>&#128196; <b>Report Generated:</b> {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</span>
        <span>&#128270; <b>Open Ports:</b> {total}</span>
    </div>
    """


# ===============================================================
# FINDINGS TABLE
# ===============================================================

def build_findings_table(findings):
    rows = ""
    priority = 1
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    sorted_f = sorted(
        findings,
        key=lambda f: (
            sev_order.get(f.get("severity", "INFO"), 5),
            -f.get("known_exploited_count", 0),
            -max((float(c["cvss"]) for c in f.get("cves", [])
                  if c["cvss"] != "N/A"), default=0)
        )
    )

    for f in sorted_f:
        sev  = f.get("severity", "INFO")
        bg   = SEV_BG.get(sev, "#fff")
        kev  = f.get("known_exploited_count", 0)
        inc  = len(f.get("incidents", []))
        cves = len(f.get("cves", []))
        top_cvss = "N/A"
        top_cve  = "None"
        if f.get("cves"):
            top  = f["cves"][0]
            top_cve  = top["id"]
            top_cvss = str(top["cvss"])

        kev_html = kev_badge() if kev > 0 else ""
        inc_html = f'<span style="color:#2980b9;font-size:12px;">&#128269; {inc} incident(s)</span>' if inc > 0 else ""

        rows += f"""
        <tr style="background:{bg};" onclick="toggleDetail('d{f['port']}')" class="finding-row">
            <td style="font-weight:bold;text-align:center;">{priority}</td>
            <td><b>{f['port']}</b></td>
            <td>{f['product']}</td>
            <td style="font-family:monospace;font-size:12px;">{f['version']}</td>
            <td>{sev_badge(sev)} {kev_html}</td>
            <td style="text-align:center;">{cves}</td>
            <td style="font-family:monospace;font-size:12px;">{top_cve}</td>
            <td style="text-align:center;font-weight:bold;">{top_cvss}</td>
            <td>{inc_html}</td>
        </tr>
        <tr id="d{f['port']}" class="detail-row" style="display:none;">
            <td colspan="9">{build_detail_card(f)}</td>
        </tr>
        """
        priority += 1

    return f"""
    <h2>&#128203; All Findings <span style="font-size:14px;color:#666;">(click any row to expand)</span></h2>
    <div class="table-wrap">
    <table class="findings-table">
        <thead>
            <tr>
                <th>#</th><th>Port</th><th>Product</th><th>Version</th>
                <th>Severity</th><th>CVEs</th><th>Top CVE</th>
                <th>CVSS</th><th>Incidents</th>
            </tr>
        </thead>
        <tbody>{rows}</tbody>
    </table>
    </div>
    """


# ===============================================================
# DETAIL CARD (expanded row)
# ===============================================================

def build_detail_card(f):
    # CVE list
    cve_rows = ""
    for cve in f.get("cves", [])[:10]:
        kev_flag = kev_badge() if cve.get("known_exploited") else ""
        try:
            score = float(cve["cvss"])
            if score >= 9.0:
                score_color = "#e74c3c"
            elif score >= 7.0:
                score_color = "#e67e22"
            else:
                score_color = "#f1c40f"
        except Exception:
            score_color = "#999"

        desc = cve.get("description", "")[:120] + "..." if len(cve.get("description","")) > 120 else cve.get("description","")
        cve_rows += f"""
        <tr>
            <td style="font-family:monospace;font-weight:bold;">{cve['id']}</td>
            <td style="font-weight:bold;color:{score_color};">{cve['cvss']}</td>
            <td>{kev_flag}</td>
            <td style="font-size:12px;color:#555;">{desc}</td>
        </tr>"""

    cve_section = ""
    if cve_rows:
        cve_section = f"""
        <h4 style="color:#2c3e50;">&#128274; CVEs Found ({len(f.get('cves',[]))} total)</h4>
        <table class="inner-table">
            <thead><tr><th>CVE ID</th><th>CVSS</th><th>KEV</th><th>Description</th></tr></thead>
            <tbody>{cve_rows}</tbody>
        </table>"""

    # Incident matches
    inc_section = ""
    for inc in f.get("incidents", []):
        actors = ", ".join(inc.get("threat_actors", []))
        confidence = inc.get("confidence", "confirmed")
        conf_badge_html = possible_badge() if confidence == "possible" else confirmed_badge()
        caveat = ('<p style="color:#b9770e;font-size:12px;"><b>Note:</b> this was matched by product '
                  'name only -- the exact vulnerable version/CVE for this incident was not confirmed '
                  'on this port, so this service may already be patched.</p>') if confidence == "possible" else ""
        inc_section += f"""
        <div class="incident-card">
            <div class="incident-title">&#128683; {inc['name']} ({inc['year']}) {conf_badge_html}</div>
            <div class="incident-body">
                <p><b>Threat Actors:</b> {actors}</p>
                <p><b>What Happened:</b> {inc.get('description','')[:300]}...</p>
                <p><b>Impact:</b> {inc.get('impact','')}</p>
                {caveat}
                <p class="fix-box"><b>Fix:</b> {inc.get('remediation','')}</p>
                {f'<p><b>Metasploit Module:</b> <code>{inc["metasploit_module"]}</code></p>' if inc.get("metasploit_module") else ""}
            </div>
        </div>"""

    if not inc_section:
        inc_section = '<p style="color:#999;font-style:italic;">No real-world incident match for this port.</p>'

    cpe_info = f'<span style="font-family:monospace;font-size:12px;color:#666;">{f.get("cpe","Unknown")}</span>'

    return f"""
    <div class="detail-card">
        <div style="display:flex;gap:40px;flex-wrap:wrap;margin-bottom:16px;">
            <div><b>Port:</b> {f['port']} &nbsp;|&nbsp; <b>Product:</b> {f['product']}
                 &nbsp;|&nbsp; <b>Version:</b> {f['version']}
                 &nbsp;|&nbsp; <b>CPE:</b> {cpe_info}</div>
        </div>
        {cve_section}
        <h4 style="color:#8e44ad;margin-top:16px;">&#127758; Real-World Incidents</h4>
        {inc_section}
    </div>
    """


# ===============================================================
# ATTACK CHAINS SECTION
# ===============================================================

def build_chains_section(chains):
    if not chains:
        return "<p>No attack chains detected.</p>"

    html = "<h2>&#9875; Attack Chains Detected</h2>"
    html += f"<p style='color:#555;'>The following multi-step attack paths are possible because <b>multiple vulnerable services are running on the same machine</b>.</p>"

    for chain in chains:
        sev   = chain.get("severity", "HIGH")
        color = SEV_COLOR.get(sev, "#999")
        steps_html = "".join(
            f'<div class="step"><span class="step-num">{i+1}</span> {step}</div>'
            for i, step in enumerate(chain.get("steps", []))
        )
        prods = [p for p, _ in chain.get("confirmed_products", [])]

        confidence = chain.get("confidence", "CONFIRMED")
        conf_html = possible_badge() if "UNCONFIRMED" in confidence or "possible" in confidence.lower() else confirmed_badge()
        html += f"""
        <div class="chain-card" style="border-left:5px solid {color};">
            <div class="chain-header">
                <span class="chain-id">{chain['chain_id']}</span>
                <span class="chain-name">{chain['name']}</span>
                {sev_badge(sev)}
                {conf_html}
            </div>
            <div class="chain-services">
                <b>Requires:</b> {" + ".join(prods)}
            </div>
            <div class="chain-steps">{steps_html}</div>
            <div class="chain-impact">
                <b>&#128683; Impact:</b> {chain.get('impact','')}
            </div>
            <div class="fix-box">
                <b>&#9989; Fix:</b> {chain.get('remediation','')}
            </div>
            <div style="margin-top:8px;font-size:12px;font-family:monospace;color:#666;">
                Metasploit: <code>{chain.get('metasploit_demo','N/A')}</code>
            </div>
        </div>"""

    return html


# ===============================================================
# FULL HTML PAGE
# ===============================================================

def build_html(summary_html, table_html, chains_html, target):
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VAPT Report - {target}</title>
    <style>
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            font-family: 'Segoe UI', Arial, sans-serif;
            background: #f0f2f5;
            color: #2c3e50;
            font-size: 14px;
        }}
        .topbar {{
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 50%, #0f3460 100%);
            color: white;
            padding: 24px 40px;
        }}
        .topbar h1 {{ font-size: 26px; font-weight: 700; letter-spacing: 1px; }}
        .topbar .subtitle {{ color: #a0b4d4; font-size: 13px; margin-top: 4px; }}
        .container {{ max-width: 1300px; margin: 0 auto; padding: 30px 20px; }}
        .section {{ background: white; border-radius: 10px; padding: 24px;
                    margin-bottom: 24px; box-shadow: 0 2px 8px rgba(0,0,0,0.07); }}
        .section h2 {{ font-size: 18px; margin-bottom: 16px; color: #1a1a2e;
                       padding-bottom: 8px; border-bottom: 2px solid #f0f2f5; }}

        /* Summary cards */
        .summary-grid {{ display: flex; gap: 16px; flex-wrap: wrap; margin-bottom: 20px; }}
        .summary-card {{
            flex: 1; min-width: 140px; background: #fff; border-radius: 8px;
            padding: 16px; text-align: center;
            box-shadow: 0 2px 6px rgba(0,0,0,0.08);
        }}
        .card-number {{ font-size: 36px; font-weight: 700; }}
        .card-label  {{ font-size: 12px; color: #666; margin-top: 4px; }}
        .meta-bar {{
            display: flex; gap: 24px; flex-wrap: wrap;
            background: #f8f9fa; padding: 12px 16px;
            border-radius: 8px; font-size: 13px; color: #555;
        }}

        /* Findings table */
        .table-wrap {{ overflow-x: auto; }}
        .findings-table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
        .findings-table thead th {{
            background: #1a1a2e; color: white; padding: 10px 12px;
            text-align: left; font-weight: 600; white-space: nowrap;
        }}
        .findings-table tbody td {{ padding: 10px 12px; border-bottom: 1px solid #eee; }}
        .finding-row {{ cursor: pointer; transition: background 0.15s; }}
        .finding-row:hover {{ filter: brightness(0.97); }}

        /* Detail card */
        .detail-card {{
            background: #fafbfc; border: 1px solid #e0e0e0;
            border-radius: 8px; padding: 20px; margin: 8px 0;
        }}
        .inner-table {{ width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }}
        .inner-table th {{ background: #ecf0f1; padding: 7px 10px; text-align: left; }}
        .inner-table td {{ padding: 7px 10px; border-bottom: 1px solid #eee; }}

        /* Incident card */
        .incident-card {{
            border: 1px solid #d5b4f0; border-radius: 8px;
            margin: 10px 0; overflow: hidden;
        }}
        .incident-title {{
            background: #8e44ad; color: white;
            padding: 10px 16px; font-weight: bold; font-size: 14px;
        }}
        .incident-body {{ padding: 14px 16px; }}
        .incident-body p {{ margin-bottom: 8px; line-height: 1.5; }}

        /* Fix box */
        .fix-box {{
            background: #e8f8f0; border-left: 4px solid #27ae60;
            padding: 10px 14px; border-radius: 4px;
            margin-top: 10px; font-size: 13px;
        }}

        /* Attack chains */
        .chain-card {{
            background: #fff; border-radius: 8px; padding: 20px;
            margin-bottom: 20px; box-shadow: 0 2px 6px rgba(0,0,0,0.07);
        }}
        .chain-header {{ display: flex; align-items: center; gap: 12px; margin-bottom: 12px; }}
        .chain-id {{ background: #2c3e50; color: white; padding: 4px 10px;
                     border-radius: 6px; font-size: 12px; font-weight: bold; }}
        .chain-name {{ font-size: 16px; font-weight: 700; flex: 1; }}
        .chain-services {{ font-size: 13px; color: #555; margin-bottom: 14px; }}
        .chain-steps {{ margin: 14px 0; }}
        .step {{
            display: flex; align-items: flex-start; gap: 12px;
            margin-bottom: 10px; font-size: 13px; line-height: 1.5;
        }}
        .step-num {{
            background: #0f3460; color: white; border-radius: 50%;
            width: 24px; height: 24px; display: flex;
            align-items: center; justify-content: center;
            font-size: 11px; font-weight: bold; flex-shrink: 0;
        }}
        .chain-impact {{
            background: #fdf0ef; border-left: 4px solid #e74c3c;
            padding: 10px 14px; border-radius: 4px; margin-top: 10px;
            font-size: 13px;
        }}

        /* Footer */
        .footer {{
            text-align: center; padding: 20px; color: #999; font-size: 12px;
        }}
    </style>
    <script>
        function toggleDetail(id) {{
            var row = document.getElementById(id);
            row.style.display = (row.style.display === 'none') ? 'table-row' : 'none';
        }}
    </script>
</head>
<body>

<div class="topbar">
    <h1>&#128270; VAPT Threat Intelligence Report</h1>
    <div class="subtitle">
        Automated Vulnerability Assessment with Real-World Threat Intelligence &nbsp;|&nbsp;
        Target: {target} &nbsp;|&nbsp;
        Generated: {datetime.datetime.now().strftime("%d %B %Y, %H:%M")}
    </div>
</div>

<div class="container">

    <div class="section">
        <h2>&#128200; Executive Summary</h2>
        {summary_html}
    </div>

    <div class="section">
        {table_html}
    </div>

    <div class="section">
        {chains_html}
    </div>

</div>

<div class="footer">
    VAPT Tool with Real-World Threat Intelligence &nbsp;|&nbsp;
    Data Sources: NVD (NIST), CISA KEV, Nmap &nbsp;|&nbsp;
    For authorized testing only
</div>

</body>
</html>"""


# ===============================================================
# MAIN
# ===============================================================

def main():
    print("=" * 58)
    print("  VAPT Tool -- Stage 5: HTML Report Generator")
    print("=" * 58)

    # Load final report
    print(f"\n[Report] Reading {INPUT_FILE}...")
    with open(INPUT_FILE, "r") as f:
        data = json.load(f)

    findings = data["findings"]
    chains   = data.get("attack_chains", [])
    target   = data.get("target", "Unknown")
    scan_time = data.get("scan_time", "Unknown")

    print(f"[Report] Loaded {len(findings)} findings, {len(chains)} attack chains")

    # Build each section
    print("[Report] Building executive summary...")
    summary_html = build_summary(findings, chains, target, scan_time)

    print("[Report] Building findings table...")
    table_html = build_findings_table(findings)

    print("[Report] Building attack chains section...")
    chains_html = build_chains_section(chains)

    # Assemble full HTML
    print("[Report] Assembling HTML page...")
    html = build_html(summary_html, table_html, chains_html, target)

    # Save
    with open(OUTPUT_FILE, "w") as f:
        f.write(html)

    print(f"\n[Report] Saved: {OUTPUT_FILE}")
    print(f"[Report] Open in browser: firefox {OUTPUT_FILE}")

    # Print stats
    crit = sum(1 for f in findings if f.get("severity") == "CRITICAL")
    kev  = sum(f.get("known_exploited_count", 0) for f in findings)
    inc  = sum(len(f.get("incidents", [])) for f in findings)
    print("\n" + "=" * 58)
    print("  REPORT SUMMARY")
    print("=" * 58)
    print(f"  Total ports    : {len(findings)}")
    print(f"  Critical       : {crit}")
    print(f"  KEV (active)   : {kev}")
    print(f"  Incidents      : {inc}")
    print(f"  Attack chains  : {len(chains)}")
    print(f"  Saved to       : {OUTPUT_FILE}")
    print("=" * 58)


if __name__ == "__main__":
    main()
