"""
report_generator.py  -  Stage 5: HTML Report Generator (+ HTML escaping)
"""

import datetime
import html
import json
import csv
import io

INPUT_FILE = "final_report.json"
OUTPUT_FILE = "report.html"

SEV_COLOR = {
    "CRITICAL": "#e74c3c",
    "HIGH": "#e67e22",
    "MEDIUM": "#f1c40f",
    "LOW": "#2ecc71",
    "INFO": "#95a5a6",
}

SEV_BG = {
    "CRITICAL": "#fdf0ef",
    "HIGH": "#fef5ec",
    "MEDIUM": "#fefdf0",
    "LOW": "#effdf4",
    "INFO": "#f4f4f4",
}


def esc(value):
    return html.escape("" if value is None else str(value), quote=True)


def sev_badge(sev):
    safe_sev = esc(sev)
    color = SEV_COLOR.get(sev, "#999")
    return (
        f'<span style="background:{color};color:white;padding:3px 10px;'
        f'border-radius:12px;font-size:12px;font-weight:bold;">{safe_sev}</span>'
    )


def kev_badge():
    return (
        '<span style="background:#8e44ad;color:white;padding:3px 8px;'
        'border-radius:12px;font-size:11px;font-weight:bold;">'
        "ACTIVELY EXPLOITED</span>"
    )


def possible_badge():
    return (
        '<span style="background:#f39c12;color:white;padding:3px 8px;'
        'border-radius:12px;font-size:11px;font-weight:bold;" '
        'title="Product name matched but the exact vulnerable version/CVE was not confirmed -- may not actually apply.">'
        "POSSIBLE MATCH</span>"
    )


def confirmed_badge():
    return (
        '<span style="background:#27ae60;color:white;padding:3px 8px;'
        'border-radius:12px;font-size:11px;font-weight:bold;">CONFIRMED</span>'
    )


def build_summary(findings, chains, target, scan_time, recon=None):
    total = len(findings)
    crit = sum(1 for f in findings if f.get("severity") == "CRITICAL")
    high = sum(1 for f in findings if f.get("severity") == "HIGH")
    kev = sum(f.get("known_exploited_count", 0) for f in findings)
    inc = sum(len(f.get("incidents", [])) for f in findings)
    cve_tot = sum(len(f.get("cves", [])) for f in findings)
    hosts_html = (
        f'<span>&#127760; <b>Hosts Discovered:</b> {len(recon["hosts"])}</span>'
        if recon and recon.get("hosts")
        else ""
    )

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
        <span>&#127745; <b>Target:</b> {esc(target)}</span>
        <span>&#128337; <b>Scan Time:</b> {esc(scan_time)}</span>
        <span>&#128196; <b>Report Generated:</b> {esc(datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))}</span>
        <span>&#128270; <b>Open Ports:</b> {total}</span>
        {hosts_html}
    </div>
    """


def build_recon_section(recon):
    if not recon or not recon.get("hosts"):
        return ""

    hosts = recon["hosts"]
    rows = ""
    for h in hosts:
        hostname = h.get("hostname", "Unknown")
        ip = h.get("ip", "Unknown")
        is_root = hostname == recon.get("target")
        tag = (
            ' <span style="background:#2980b9;color:white;padding:2px 8px;'
            'border-radius:10px;font-size:10px;font-weight:bold;">ROOT DOMAIN</span>'
            if is_root
            else ""
        )
        rows += f"""
        <tr>
            <td style="font-family:monospace;">{esc(hostname)}{tag}</td>
            <td style="font-family:monospace;">{esc(ip)}</td>
        </tr>"""

    return f"""
    <h2>&#127760; Information Gathering &mdash; Subdomains Discovered</h2>
    <p style="color:#555;margin-bottom:12px;">
        Enumerated from <b>{esc(recon.get("target", "Unknown"))}</b> via certificate transparency logs (crt.sh)
        and DNS brute-forcing. {len(hosts)} live host(s) resolved and scanned.
    </p>
    <div class="table-wrap">
    <table class="findings-table">
        <thead><tr><th>Hostname</th><th>Resolved IP</th></tr></thead>
        <tbody>{rows}</tbody>
    </table>
    </div>
    """


def build_detail_card(f):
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

        desc = esc(cve.get("description", ""))
        match_method = cve.get("match_method")
        is_confirmed = match_method == "cpe"
        if not is_confirmed:
            title = esc(
                "Only the product name matched in NVD -- this CVE's vulnerable "
                "version range was not checked against the version actually found here. "
                "It may not apply to this host at all."
                if match_method == "keyword_unconfirmed"
                else "This finding predates version-match tracking -- re-run enrichment to "
                "check whether it was confirmed against the exact version or only guessed."
            )
            unconfirmed_flag = (
                f'<span style="background:#f39c12;color:white;padding:2px 7px;'
                f'border-radius:10px;font-size:10px;font-weight:bold;" '
                f'title="{title}">UNCONFIRMED VERSION</span>'
            )
        else:
            unconfirmed_flag = ""

        cve_rows += f"""
        <tr>
            <td style="font-family:monospace;font-weight:bold;">{esc(cve.get('id', ''))}</td>
            <td style="font-weight:bold;color:{score_color};">{esc(cve.get('cvss', 'N/A'))}</td>
            <td>{kev_flag}</td>
            <td style="font-size:12px;color:#555;">{desc} {unconfirmed_flag}</td>
        </tr>"""

    any_unconfirmed = any(c.get("match_method") != "cpe" for c in f.get("cves", []))
    unconfirmed_banner = ""
    if any_unconfirmed:
        unconfirmed_banner = f"""
        <p style="background:#fff8e6;border-left:4px solid #f39c12;padding:10px 14px;
                  border-radius:4px;font-size:12px;color:#7a5c00;margin-bottom:10px;">
            <b>&#9888; Note:</b> NVD's exact CPE/version lookup failed for
            <b>{esc(f.get('product', 'this product'))} {esc(f.get('version', ''))}</b>, so some CVEs below
            were found only by matching the product name in NVD's text search.
            These CVEs' real affected-version ranges were never checked against
            <b>{esc(f.get('version', 'the version found here'))}</b> -- several may be for much
            older releases and not actually apply. Verify manually before treating them as confirmed.
        </p>"""

    cve_section = ""
    if cve_rows:
        cve_section = f"""
        <h4 style="color:#2c3e50;">&#128274; CVEs Found ({len(f.get('cves', []))} total)</h4>
        {unconfirmed_banner}
        <table class="inner-table">
            <thead><tr><th>CVE ID</th><th>CVSS</th><th>KEV</th><th>Description</th></tr></thead>
            <tbody>{cve_rows}</tbody>
        </table>"""

    inc_section = ""
    for inc in f.get("incidents", []):
        actors = esc(", ".join(inc.get("threat_actors", [])))
        confidence = inc.get("confidence", "confirmed")
        conf_badge_html = possible_badge() if confidence == "possible" else confirmed_badge()
        caveat = (
            '<p style="color:#b9770e;font-size:12px;"><b>Note:</b> this was matched by product '
            "name only -- the exact vulnerable version/CVE for this incident was not confirmed "
            "on this port, so this service may already be patched.</p>"
            if confidence == "possible"
            else ""
        )
        msf_html = (
            f'<p><b>Metasploit Module:</b> <code>{esc(inc["metasploit_module"])}</code></p>'
            if inc.get("metasploit_module")
            else ""
        )
        inc_section += f"""
        <div class="incident-card">
            <div class="incident-title">&#128683; {esc(inc.get('name', ''))} ({esc(inc.get('year', ''))}) {conf_badge_html}</div>
            <div class="incident-body">
                <p><b>Threat Actors:</b> {actors}</p>
                <p><b>What Happened:</b> {esc(inc.get('description', ''))}</p>
                <p><b>Impact:</b> {esc(inc.get('impact', ''))}</p>
                {caveat}
                <p class="fix-box"><b>Fix:</b> {esc(inc.get('remediation', ''))}</p>
                {msf_html}
            </div>
        </div>"""

    if not inc_section:
        inc_section = '<p style="color:#999;font-style:italic;">No real-world incident match for this port.</p>'

    cpe_info = f'<span style="font-family:monospace;font-size:12px;color:#666;">{esc(f.get("cpe", "Unknown"))}</span>'
    host_label = f.get("hostname") or f.get("host")
    host_line = f"<b>Host:</b> {esc(host_label)} &nbsp;|&nbsp; " if host_label else ""

    return f"""
    <div class="detail-card">
        <div style="display:flex;gap:40px;flex-wrap:wrap;margin-bottom:16px;">
            <div>{host_line}<b>Port:</b> {esc(f.get('port', ''))} &nbsp;|&nbsp; <b>Product:</b> {esc(f.get('product', ''))}
                 &nbsp;|&nbsp; <b>Version:</b> {esc(f.get('version', ''))}
                 &nbsp;|&nbsp; <b>CPE:</b> {cpe_info}</div>
        </div>
        {cve_section}
        <h4 style="color:#8e44ad;margin-top:16px;">&#127758; Real-World Incidents</h4>
        {inc_section}
    </div>
    """


def build_findings_table(findings):
    rows = ""
    priority = 1
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

    def top_cvss(finding):
        values = []
        for cve in finding.get("cves", []):
            try:
                values.append(float(cve.get("cvss", 0)))
            except (TypeError, ValueError):
                continue
        return max(values, default=0.0)

    sorted_f = sorted(
        findings,
        key=lambda f: (
            sev_order.get(f.get("severity", "INFO"), 5),
            -int(f.get("known_exploited_count", 0) or 0),
            -top_cvss(f),
        ),
    )

    for f in sorted_f:
        sev = f.get("severity", "INFO")
        bg = SEV_BG.get(sev, "#fff")
        kev = f.get("known_exploited_count", 0)
        inc = len(f.get("incidents", []))
        cves = len(f.get("cves", []))
        top_cvss = "N/A"
        top_cve = "None"
        if f.get("cves"):
            top = f["cves"][0]
            top_cve = str(top["id"])
            top_cvss = str(top["cvss"])

        kev_html = kev_badge() if kev > 0 else ""
        inc_html = (
            f'<span style="color:#2980b9;font-size:12px;">&#128269; {inc} incident(s)</span>'
            if inc > 0
            else ""
        )

        row_id = f"d{priority}"
        host_label = f.get("hostname") or f.get("host") or "Unknown"

        rows += f"""
        <tr style="background:{bg};" onclick="toggleDetail('{row_id}')" class="finding-row">
            <td style="font-weight:bold;text-align:center;">{priority}</td>
            <td style="font-family:monospace;font-size:12px;">{esc(host_label)}</td>
            <td><b>{esc(f.get('port', ''))}</b></td>
            <td>{esc(f.get('product', ''))}</td>
            <td style="font-family:monospace;font-size:12px;">{esc(f.get('version', ''))}</td>
            <td>{sev_badge(sev)} {kev_html}</td>
            <td style="text-align:center;">{cves}</td>
            <td style="font-family:monospace;font-size:12px;">{esc(top_cve)}</td>
            <td style="text-align:center;font-weight:bold;">{esc(top_cvss)}</td>
            <td>{inc_html}</td>
        </tr>
        <tr id="{row_id}" class="detail-row" style="display:none;">
            <td colspan="10">{build_detail_card(f)}</td>
        </tr>
        """
        priority += 1

    return f"""
    <h2>&#128203; All Findings <span style="font-size:14px;color:#666;">(click any row to expand)</span></h2>
    <div class="table-wrap">
    <table class="findings-table">
        <thead>
            <tr>
                <th>#</th><th>Host</th><th>Port</th><th>Product</th><th>Version</th>
                <th>Severity</th><th>CVEs</th><th>Top CVE</th>
                <th>CVSS</th><th>Incidents</th>
            </tr>
        </thead>
        <tbody>{rows}</tbody>
    </table>
    </div>
    """


def build_chains_section(chains):
    if not chains:
        return "<p>No attack chains detected.</p>"

    html_out = "<h2>&#9875; Attack Chains Detected</h2>"
    html_out += (
        "<p style='color:#555;'>The following multi-step attack paths are possible because "
        "<b>multiple vulnerable services are running on the same machine</b>.</p>"
    )

    for chain in chains:
        sev = chain.get("severity", "HIGH")
        color = SEV_COLOR.get(sev, "#999")
        steps_html = "".join(
            f'<div class="step"><span class="step-num">{i + 1}</span> {esc(step)}</div>'
            for i, step in enumerate(chain.get("steps", []))
        )
        prods = [esc(p) for p, _ in chain.get("confirmed_products", [])]
        confidence = chain.get("confidence", "CONFIRMED")
        conf_html = (
            possible_badge()
            if "UNCONFIRMED" in confidence or "possible" in confidence.lower()
            else confirmed_badge()
        )
        host_note = (
            f" on <b>{esc(chain['target_host'])}</b>" if chain.get("target_host") else ""
        )

        html_out += f"""
        <div class="chain-card" style="border-left:5px solid {color};">
            <div class="chain-header">
                <span class="chain-id">{esc(chain.get('chain_id', ''))}</span>
                <span class="chain-name">{esc(chain.get('name', ''))}</span>
                {sev_badge(sev)}
                {conf_html}
            </div>
            <div class="chain-services">
                <b>Requires{host_note}:</b> {" + ".join(prods)}
            </div>
            <div class="chain-steps">{steps_html}</div>
            <div class="chain-impact">
                <b>&#128683; Impact:</b> {esc(chain.get('impact', ''))}
            </div>
            <div class="fix-box">
                <b>&#9989; Fix:</b> {esc(chain.get('remediation', ''))}
            </div>
            <div style="margin-top:8px;font-size:12px;font-family:monospace;color:#666;">
                Metasploit: <code>{esc(chain.get('metasploit_demo', 'N/A'))}</code>
            </div>
        </div>"""

    return html_out


def build_html(summary_html, recon_html, table_html, chains_html, target):
    safe_target = esc(target)
    gen_time = esc(datetime.datetime.now().strftime("%d %B %Y, %H:%M"))
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VAPT Report - {safe_target}</title>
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
        .table-wrap {{ overflow-x: auto; }}
        .findings-table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
        .findings-table thead th {{
            background: #1a1a2e; color: white; padding: 10px 12px;
            text-align: left; font-weight: 600; white-space: nowrap;
        }}
        .findings-table tbody td {{ padding: 10px 12px; border-bottom: 1px solid #eee; }}
        .finding-row {{ cursor: pointer; transition: background 0.15s; }}
        .finding-row:hover {{ filter: brightness(0.97); }}
        .detail-card {{
            background: #fafbfc; border: 1px solid #e0e0e0;
            border-radius: 8px; padding: 20px; margin: 8px 0;
        }}
        .inner-table {{ width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }}
        .inner-table th {{ background: #ecf0f1; padding: 7px 10px; text-align: left; }}
        .inner-table td {{ padding: 7px 10px; border-bottom: 1px solid #eee; }}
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
        .fix-box {{
            background: #e8f8f0; border-left: 4px solid #27ae60;
            padding: 10px 14px; border-radius: 4px;
            margin-top: 10px; font-size: 13px;
        }}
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
        Target: {safe_target} &nbsp;|&nbsp;
        Generated: {gen_time}
    </div>
</div>

<div class="container">

    <div class="section">
        <h2>&#128200; Executive Summary</h2>
        {summary_html}
    </div>

    {f'<div class="section">{recon_html}</div>' if recon_html else ""}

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


def build_csv_report(findings, chains=None, target="Unknown"):
    """Create CSV text containing prioritized findings and remediation context."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Target", "Host", "Port", "Product", "Version", "Severity",
        "KEV Count", "CVEs", "Top CVE", "Top CVSS", "Incident Matches", "CPE"
    ])

    for finding in findings:
        cves = finding.get("cves", [])
        top_cve = cves[0] if cves else {}
        writer.writerow([
            target,
            finding.get("hostname") or finding.get("host") or "",
            finding.get("port", ""),
            finding.get("product", ""),
            finding.get("version", ""),
            finding.get("severity", "INFO"),
            finding.get("known_exploited_count", 0),
            len(cves),
            top_cve.get("id", ""),
            top_cve.get("cvss", "N/A"),
            len(finding.get("incidents", [])),
            finding.get("cpe", ""),
        ])

    return output.getvalue()


def main():
    print("=" * 58)
    print("  VAPT Tool -- Stage 5: HTML Report Generator")
    print("=" * 58)

    with open(INPUT_FILE, "r") as f:
        data = json.load(f)

    findings = data["findings"]
    chains = data.get("attack_chains", [])
    recon = data.get("recon")
    target = data.get("target", "Unknown")
    scan_time = data.get("scan_time", "Unknown")

    summary_html = build_summary(findings, chains, target, scan_time, recon)
    recon_html = build_recon_section(recon)
    table_html = build_findings_table(findings)
    chains_html = build_chains_section(chains)
    html_doc = build_html(summary_html, recon_html, table_html, chains_html, target)

    with open(OUTPUT_FILE, "w") as f:
        f.write(html_doc)

    print(f"[Report] Saved: {OUTPUT_FILE}")

    with open("findings.csv", "w", newline="", encoding="utf-8") as f:
        f.write(build_csv_report(findings, chains, target))

    print("[Report] Saved: findings.csv")


if __name__ == "__main__":
    main()