"""
incident_matcher.py  —  Stage 3: Incident Correlation
=====================================================
PURPOSE:
  Takes the enriched findings (CVEs per port) and asks:
  "Has any of these CVEs been used in a famous real-world attack?"

HOW IT WORKS:
  1. Load incident_dataset.json  (10 famous attacks, hand-curated)
  2. Load scan_findings_enriched.json  (30 ports with CVEs)
  3. For each port finding:
       - Get the list of CVE IDs found for that port
       - Check if any CVE ID matches an incident's "match_cves" list
       - Also check if the product name matches an incident's "match_products"
       - If match found → attach the incident details to the finding
  4. Save the result as master_report.json

WHY TWO MATCHING STRATEGIES?
  CVE match (exact):   finds WannaCry if CVE-2017-0144 is in findings
  Product match:       finds Samba incidents even if the exact CVE
                       wasn't returned by NVD (backup safety net)

Run:    python incident_matcher.py
Input:  scan_findings_enriched.json + incident_dataset.json
Output: master_report.json
"""

import json


# ═══════════════════════════════════════════════════════════════
# LOAD FUNCTIONS
# ═══════════════════════════════════════════════════════════════

def load_incidents(filepath="incident_dataset.json"):
    """
    Load the hand-curated incident database.
    Returns a list of incident dictionaries.
    """
    with open(filepath, "r") as f:
        data = json.load(f)
    incidents = data["incidents"]
    print(f"[Incidents] Loaded {len(incidents)} real-world incident records")
    return incidents


def load_enriched_findings(filepath="scan_findings_enriched.json"):
    """
    Load the CVE-enriched port findings from enricher.py output.
    Returns the full data dict (target, scan_time, findings list).
    """
    with open(filepath, "r") as f:
        data = json.load(f)
    print(f"[Findings] Loaded {len(data['findings'])} port findings")
    return data


# ═══════════════════════════════════════════════════════════════
# MATCHING LOGIC
# ═══════════════════════════════════════════════════════════════

def find_matching_incidents(finding, incidents):
    """
    For a single port finding, find all matching incidents.

    STRATEGY 1 — CVE ID match (most precise):
      Get CVE IDs found for this port: ["CVE-2017-0144", "CVE-2008-4994"]
      For each incident, check if any of its match_cves are in our list.
      CVE-2017-0144 is in INC-002 (WannaCry) → MATCH

    STRATEGY 2 — Product name match (backup):
      Get product name: "Samba smbd"
      For each incident, check if our product is in its match_products list.
      "Samba smbd" matches INC-003 (Samba usermap_script) → MATCH

    Returns a list of matched incident dictionaries.
    """
    matched = []

    # Get the CVE IDs for this port as a set for fast lookup
    # e.g. {"CVE-2017-0144", "CVE-2007-2447", "CVE-2008-4994"}
    port_cve_ids = {cve["id"] for cve in finding.get("cves", [])}
    port_product = finding.get("product", "").lower()

    for incident in incidents:

        already_matched = False

        # ── Strategy 1: CVE ID exact match ───────────────────
        # incident["match_cves"] = ["CVE-2017-0144"]
        # port_cve_ids = {"CVE-2017-0144", "CVE-2007-2447"}
        # intersection = {"CVE-2017-0144"} → not empty → MATCH
        incident_cves = set(incident.get("match_cves", []))
        if incident_cves & port_cve_ids:   # & = intersection (common elements)
            matched.append({
                "incident_id":    incident["id"],
                "name":           incident["name"],
                "cve":            incident["cve"],
                "year":           incident["year"],
                "description":    incident["description"],
                "threat_actors":  incident["threat_actors"],
                "impact":         incident["impact"],
                "attack_type":    incident["attack_type"],
                "exploit_in_metasploit": incident["exploit_in_metasploit"],
                "metasploit_module":     incident.get("metasploit_module"),
                "remediation":    incident["remediation"],
                "reference":      incident["reference"],
                "match_method":   "cve_id",   # how we found this match
                "confidence":     "confirmed"  # exact CVE ID matched
            })
            already_matched = True

        # ── Strategy 2: Product name match (only if no CVE match yet) ──
        # This catches cases where NVD didn't return the exact CVE
        # but the product name makes it obvious (e.g. "Samba" → Samba incidents)
        if not already_matched:
            incident_products = [p.lower() for p in incident.get("match_products", [])]
            if any(prod in port_product or port_product in prod
                   for prod in incident_products):
                matched.append({
                    "incident_id":    incident["id"],
                    "name":           incident["name"],
                    "cve":            incident["cve"],
                    "year":           incident["year"],
                    "description":    incident["description"],
                    "threat_actors":  incident["threat_actors"],
                    "impact":         incident["impact"],
                    "attack_type":    incident["attack_type"],
                    "exploit_in_metasploit": incident["exploit_in_metasploit"],
                    "metasploit_module":     incident.get("metasploit_module"),
                    "remediation":    incident["remediation"],
                    "reference":      incident["reference"],
                    "match_method":   "product_name",   # found by product name
                    "confidence":     "possible"   # product matched but exact CVE wasn't confirmed; may not be the vulnerable version
                })

    return matched


# ═══════════════════════════════════════════════════════════════
# SEVERITY LABEL
# ═══════════════════════════════════════════════════════════════

def get_severity_label(finding):
    """
    Assign a human-readable severity label to a finding.

    Priority order:
    1. CRITICAL: has a KEV CVE (actively exploited RIGHT NOW)
    2. CRITICAL: has a CVE with CVSS >= 9.0
    3. HIGH:     has a CVE with CVSS 7.0–8.9
    4. MEDIUM:   has a CVE with CVSS 4.0–6.9
    5. INFO:     no CVEs found
    """
    cves = finding.get("cves", [])

    # Actively exploited → always CRITICAL
    if finding.get("known_exploited_count", 0) > 0:
        return "CRITICAL"

    if not cves:
        return "INFO"

    # Get the top CVSS score
    top_score = 0
    for cve in cves:
        try:
            score = float(cve["cvss"])
            if score > top_score:
                top_score = score
        except (ValueError, TypeError):
            pass

    if top_score >= 9.0:
        return "CRITICAL"
    elif top_score >= 7.0:
        return "HIGH"
    elif top_score >= 4.0:
        return "MEDIUM"
    else:
        return "LOW"


# ═══════════════════════════════════════════════════════════════
# MAIN MATCHING LOOP
# ═══════════════════════════════════════════════════════════════

def match_all_findings(enriched_data, incidents):
    """
    Loop through all 30 port findings.
    For each one:
      - Find matching incidents
      - Assign severity label
      - Add both to the finding
    Returns the updated findings list.
    """
    findings = enriched_data["findings"]
    total = len(findings)

    for i, finding in enumerate(findings, start=1):
        port    = finding["port"]
        product = finding["product"]
        version = finding["version"]

        print(f"\n[{i}/{total}] Port {port} — {product} {version}")

        # Find matching real-world incidents
        matched_incidents = find_matching_incidents(finding, incidents)
        finding["incidents"] = matched_incidents

        # Assign severity label
        finding["severity"] = get_severity_label(finding)

        # Print result
        if matched_incidents:
            for inc in matched_incidents:
                print(f"  ✓ INCIDENT MATCH [{inc['match_method']}]: {inc['name']} ({inc['year']})")
        else:
            print(f"  - No incident match")

        print(f"  Severity: {finding['severity']}  |  CVEs: {len(finding['cves'])}  |  KEV: {finding['known_exploited_count']}")

    return findings


# ═══════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════

def main():
    print("=" * 58)
    print("  VAPT Tool — Stage 3: Incident Correlation")
    print("=" * 58)

    # Step 1: Load data
    print("\n[Step 1] Loading incident dataset...")
    incidents = load_incidents("incident_dataset.json")

    print("\n[Step 2] Loading enriched port findings...")
    enriched_data = load_enriched_findings("scan_findings_enriched.json")

    # Step 2: Match incidents to findings
    print("\n[Step 3] Matching incidents to port findings...")
    updated_findings = match_all_findings(enriched_data, incidents)

    # Step 3: Build master report
    master_report = {
        "target":    enriched_data["target"],
        "scan_time": enriched_data["scan_time"],
        "findings":  updated_findings
    }

    # Step 4: Save
    with open("master_report.json", "w") as f:
        json.dump(master_report, f, indent=4)

    # Step 5: Print final summary
    print("\n\n" + "=" * 60)
    print("  FINAL SUMMARY — After Incident Matching")
    print("=" * 60)
    print(f"{'PORT':<8} {'PRODUCT':<25} {'SEV':<10} {'INC':<5} {'CVEs':<6} {'KEV'}")
    print("-" * 60)

    # Sort by severity for display
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    sorted_findings = sorted(
        updated_findings,
        key=lambda f: (severity_order.get(f["severity"], 5),
                       -f.get("known_exploited_count", 0))
    )

    for f in sorted_findings:
        sev   = f["severity"]
        inc   = len(f["incidents"])
        cves  = len(f["cves"])
        kev   = f["known_exploited_count"]
        print(f"{str(f['port']):<8} {f['product']:<25} {sev:<10} {inc:<5} {cves:<6} {kev}")

    print("=" * 60)

    # Highlight findings with incidents
    print("\n🔴 FINDINGS WITH REAL-WORLD INCIDENT MATCHES:")
    found_any = False
    for f in sorted_findings:
        if f["incidents"]:
            found_any = True
            for inc in f["incidents"]:
                print(f"  Port {f['port']:>5} ({f['product']}) → {inc['name']} [{inc['year']}]")
    if not found_any:
        print("  None found")

    print(f"\nSaved: master_report.json")
    print("Stage 3 complete.")


if __name__ == "__main__":
    main()
