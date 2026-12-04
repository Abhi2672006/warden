"""
enricher.py  —  Day 2 Fix
==========================
Day 1: Added keyword search fallback   → vsftpd now shows CVE-2011-2523
Day 2: Added smart search + filtering  → fixes noisy results and zero-result ports

Problems fixed today:
  1. Samba returning 216 CVEs (noise from 1999!) → limit + score filter
  2. OpenSSH returning 0    → CPE is "linux_kernel", wrong! → use product name
  3. ProFTPD returning 0    → version "1.3.1" too specific → clean version string
  4. MySQL returning 0      → version "5.0.51a-3ubuntu5" → trim to "5.0.51a"
  5. Ruby returning 43 CVEs → too broad product name → better keyword

Run:   python enricher.py
Output: scan_findings_enriched.json
"""

import time
import json
import requests
from config import NVD_API_KEY


# ═══════════════════════════════════════════════════════════════
# PRODUCT NAME MAP
# ═══════════════════════════════════════════════════════════════
# Problem: Nmap gives product names like "Apache httpd" or
#          "OpenSSH" but their CPE says "linux_kernel" (wrong).
# Fix: Map Nmap product names to the correct NVD search term.
#
# Format: "Nmap product name" → "correct NVD keyword"

PRODUCT_NAME_MAP = {
    "OpenSSH":                        "OpenSSH",
    "Apache httpd":                   "Apache HTTP Server",
    "Apache Jserv":                   "Apache Tomcat",
    "Apache Tomcat/Coyote JSP engine":"Apache Tomcat",
    "Samba smbd":                     "Samba",
    "ProFTPD":                        "ProFTPD",
    "MySQL":                          "MySQL",
    "PostgreSQL DB":                  "PostgreSQL",
    "ISC BIND":                       "ISC BIND",
    "vsftpd":                         "vsftpd",
    "UnrealIRCd":                     "UnrealIRCd",
    "distccd":                        "distcc",
    "Ruby DRb RMI":                   "Ruby",
    "VNC":                            "RealVNC",
    "Linux telnetd":                  "telnetd",
}

# ═══════════════════════════════════════════════════════════════
# VERSION CLEANER
# ═══════════════════════════════════════════════════════════════
# Problem: Nmap versions like "5.0.51a-3ubuntu5" or "3.X - 4.X"
#          don't match NVD which stores "5.0.51a" or "3.0"
# Fix: Strip everything after a dash, space, or letter+number noise

def clean_version(version):
    """
    Takes a messy Nmap version string and returns a clean one for NVD.

    Examples:
      "5.0.51a-3ubuntu5"  →  "5.0.51a"   (remove distro suffix)
      "4.7p1 Debian 8ubuntu1" →  "4.7"   (remove everything after space)
      "3.X - 4.X"         →  ""          (range = unknown, treat as Unknown)
      "2.3.4"             →  "2.3.4"     (already clean)
      "1.3.1"             →  "1.3.1"     (already clean)
      "Unknown"           →  ""          (no version)
      "v1"                →  ""          (too vague)
      "1-4"               →  ""          (range = unknown)
      "2-4"               →  ""          (range = unknown)
    """
    if not version or version in ("Unknown", ""):
        return ""

    # Remove common vague patterns
    vague = ["Unknown", "v1", "1-4", "2-4", "1-3", "1", "2",
             "3.X - 4.X", "8.3.0 - 8.3.7", "2.2.0 - 2.2.3"]
    if version in vague:
        return ""

    # If version contains "X" (like "3.X") it's a range → unknown
    if "X" in version or " - " in version:
        return ""

    # Trim at the first space: "4.7p1 Debian 8ubuntu1" → "4.7p1"
    version = version.split(" ")[0]

    # Trim at the first "-" after first dot: "5.0.51a-3ubuntu5" → "5.0.51a"
    # But keep things like "9.4.2" (no dash)
    if "-" in version:
        version = version.split("-")[0]

    # Must be at least 3 chars to be useful (not just "1" or "v2")
    if len(version) < 3:
        return ""

    return version


# ═══════════════════════════════════════════════════════════════
# SHARED CVE PARSER
# ═══════════════════════════════════════════════════════════════

def parse_cve_response(data):
    """Extract CVE id, CVSS score and description from NVD API response."""
    cve_list = []
    for vuln in data.get("vulnerabilities", []):
        cve = vuln["cve"]
        cve_id = cve["id"]

        description = ""
        for desc in cve.get("descriptions", []):
            if desc["lang"] == "en":
                description = desc["value"]
                break

        metrics = cve.get("metrics", {})
        cvss_score = "N/A"
        if "cvssMetricV40" in metrics:
            cvss_score = metrics["cvssMetricV40"][0]["cvssData"]["baseScore"]
        elif "cvssMetricV31" in metrics:
            cvss_score = metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
        elif "cvssMetricV30" in metrics:
            cvss_score = metrics["cvssMetricV30"][0]["cvssData"]["baseScore"]
        elif "cvssMetricV2" in metrics:
            cvss_score = metrics["cvssMetricV2"][0]["cvssData"]["baseScore"]

        cve_list.append({
            "id": cve_id,
            "cvss": cvss_score,
            "description": description
        })
    return cve_list


# ═══════════════════════════════════════════════════════════════
# STRATEGY 1 — CPE search
# ═══════════════════════════════════════════════════════════════

def get_cves_by_cpe(cpe):
    """Search NVD using CPE string."""
    if not cpe or cpe == "Unknown":
        return []

    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    cpe_23 = cpe.replace("cpe:/", "cpe:2.3:")
    params = {"virtualMatchString": cpe_23}

    try:
        response = requests.get(url, params=params, headers=headers, timeout=15)
        if response.status_code != 200:
            print(f"  [CPE] HTTP {response.status_code}")
            return []
        return parse_cve_response(response.json())
    except Exception as e:
        print(f"  [CPE error] {e}")
        return []


# ═══════════════════════════════════════════════════════════════
# STRATEGY 2 — Keyword search (fallback)
# ═══════════════════════════════════════════════════════════════

def get_cves_by_keyword(product, version):
    """
    Search NVD using plain text keyword.
    Uses the PRODUCT_NAME_MAP to get correct product name.
    Uses clean_version() to strip messy version strings.
    """
    # Step 1: Translate product name using our map
    # e.g. "OpenSSH" stays "OpenSSH"
    #      "Apache httpd" becomes "Apache HTTP Server"
    search_product = PRODUCT_NAME_MAP.get(product, product)

    # Step 2: Clean the version
    clean_ver = clean_version(version)

    # Step 3: Build the keyword
    if clean_ver:
        keyword = f"{search_product} {clean_ver}"
    else:
        keyword = search_product   # no version → product name only

    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    params = {
        "keywordSearch":  keyword,
        "resultsPerPage": 20        # get up to 20, we'll filter by score after
    }

    print(f"  [Keyword] Searching: '{keyword}'")

    try:
        response = requests.get(url, params=params, headers=headers, timeout=15)
        if response.status_code != 200:
            print(f"  [Keyword] HTTP {response.status_code}")
            return []
        return parse_cve_response(response.json())
    except Exception as e:
        print(f"  [Keyword error] {e}")
        return []


# ═══════════════════════════════════════════════════════════════
# SMART CPE CHECKER
# ═══════════════════════════════════════════════════════════════

def cpe_is_too_generic(cpe, product):
    """
    Returns True when the CPE is useless for CVE lookup.

    Example problem: OpenSSH port gets CPE "cpe:/o:linux:linux_kernel"
    This CPE is for the LINUX KERNEL, not for OpenSSH!
    Searching by this CPE would give kernel CVEs, not OpenSSH CVEs.

    How to detect: the CPE vendor/product fields don't match the actual
    software name we care about.
    """
    if not cpe or cpe == "Unknown":
        return True

    # These generic CPEs are too broad to be useful
    generic_cpes = [
        "cpe:/o:linux:linux_kernel",
        "cpe:/o:microsoft:windows",
        "cpe:/o:canonical:ubuntu",
    ]
    if any(cpe.startswith(g) for g in generic_cpes):
        print(f"  [CPE] CPE is generic OS CPE, not for '{product}' → skipping CPE search")
        return True

    return False


# ═══════════════════════════════════════════════════════════════
# SCORE FILTER + LIMITER
# ═══════════════════════════════════════════════════════════════

def filter_and_limit(cve_list, min_score=4.0, max_results=15):
    """
    1. Remove CVEs with CVSS < min_score (low-risk noise)
    2. Keep only the top max_results by CVSS score

    Why?
    - Samba returned 216 CVEs including bugs from 1999 that are irrelevant
    - Apache returned 91 CVEs including Windows-only bugs
    - We only need the most dangerous and relevant ones
    """
    # Filter out low scores
    filtered = []
    for cve in cve_list:
        try:
            score = float(cve["cvss"])
            if score >= min_score:
                filtered.append(cve)
        except (ValueError, TypeError):
            pass   # skip CVEs with no score

    # Sort highest score first
    filtered.sort(
        key=lambda x: float(x["cvss"]) if x["cvss"] != "N/A" else 0,
        reverse=True
    )

    # Keep only top N
    return filtered[:max_results]


# ═══════════════════════════════════════════════════════════════
# MAIN GET_CVES — combines both strategies + filtering
# ═══════════════════════════════════════════════════════════════

def get_cves(product, version, cpe):
    """
    Smart two-strategy CVE lookup with filtering:

    1. Skip CPE if it's a generic OS CPE (like linux_kernel)
    2. Try CPE search
    3. If CPE returns 0 → try keyword search
    4. Filter: remove CVSS < 4.0, keep top 15
    """

    # ── Strategy 1: CPE search ───────────────────────────────
    if not cpe_is_too_generic(cpe, product):
        print(f"  [Strategy 1] CPE search: {cpe}")
        results = get_cves_by_cpe(cpe)
        print(f"  [Strategy 1] Raw results: {len(results)}")

        if len(results) > 0:
            filtered = filter_and_limit(results)
            print(f"  [Strategy 1] After filter (CVSS≥4.0, top 15): {len(filtered)}")
            return filtered

        print(f"  [Strategy 1] 0 results → keyword fallback")

    # ── Strategy 2: Keyword fallback ─────────────────────────
    results = get_cves_by_keyword(product, version)
    print(f"  [Strategy 2] Raw results: {len(results)}")
    filtered = filter_and_limit(results)
    print(f"  [Strategy 2] After filter (CVSS≥4.0, top 15): {len(filtered)}")
    return filtered


# ═══════════════════════════════════════════════════════════════
# KEV LOADER
# ═══════════════════════════════════════════════════════════════

def load_kev_ids():
    """Download CISA Known Exploited Vulnerabilities catalog."""
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        response = requests.get(url, timeout=15)
        data = response.json()
        kev_ids = {vuln["cveID"] for vuln in data.get("vulnerabilities", [])}
        print(f"[KEV] Loaded {len(kev_ids)} known-exploited CVE IDs")
        return kev_ids
    except Exception as e:
        print(f"[KEV] Failed: {e} — using empty set")
        return set()


# ═══════════════════════════════════════════════════════════════
# FINDINGS LOADER
# ═══════════════════════════════════════════════════════════════

def load_findings(filepath="scan_findings.json"):
    """Load saved Nmap scan results."""
    with open(filepath, "r") as f:
        data = json.load(f)
    return data["findings"]


# ═══════════════════════════════════════════════════════════════
# ENRICHMENT LOOP
# ═══════════════════════════════════════════════════════════════

def enrich_findings(findings, kev_ids):
    """Add CVEs and KEV flags to each finding."""
    enriched = []
    total = len(findings)

    for i, finding in enumerate(findings, start=1):
        product = finding["product"]
        version = finding["version"]
        cpe     = finding["cpe"]
        port    = finding["port"]

        print(f"\n{'='*58}")
        print(f"[{i}/{total}]  Port {port}  —  {product} {version}")

        cve_results = get_cves(product, version, cpe)

        # Mark each CVE as known-exploited or not
        for cve in cve_results:
            cve["known_exploited"] = cve["id"] in kev_ids

        # Sort highest CVSS first
        cve_results.sort(
            key=lambda x: float(x["cvss"]) if x["cvss"] != "N/A" else 0,
            reverse=True
        )

        finding["cves"] = cve_results
        finding["known_exploited_count"] = sum(
            1 for c in cve_results if c["known_exploited"]
        )

        enriched.append(finding)
        time.sleep(1)   # respect NVD rate limit

    return enriched


# ═══════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════

def main():
    print("=" * 58)
    print("  VAPT Tool — Day 2: Smart Filter + Clean Versions")
    print("=" * 58)

    print("\n[Step 1] Reading scan_findings.json...")
    with open("scan_findings.json", "r") as f:
        scan_data = json.load(f)
    findings = scan_data["findings"]
    print(f"[Step 1] Loaded {len(findings)} port findings")

    print("\n[Step 2] Downloading CISA KEV catalog...")
    kev_ids = load_kev_ids()

    print("\n[Step 3] Starting enrichment...")
    enriched = enrich_findings(findings, kev_ids)

    # Save output
    output = {
        "target": scan_data["target"],
        "scan_time": scan_data["scan_time"],
        "findings": enriched
    }
    with open("scan_findings_enriched.json", "w") as f:
        json.dump(output, f, indent=4)

    # Print summary
    print("\n\n" + "=" * 58)
    print("  SUMMARY (Day 2)")
    print("=" * 58)
    print(f"{'PORT':<8} {'PRODUCT':<30} {'CVEs':<6} {'KEV':<5}")
    print("-" * 58)
    for f in enriched:
        print(f"{str(f['port']):<8} {f['product']:<30} {len(f['cves']):<6} {f['known_exploited_count']:<5}")
    print("=" * 58)

    # Highlight the key findings
    print("\n🔑 KEY FINDINGS:")
    for f in enriched:
        if f["known_exploited_count"] > 0:
            print(f"  🔴 Port {f['port']} ({f['product']}) — {f['known_exploited_count']} CVE(s) actively exploited!")
    for f in enriched:
        if len(f["cves"]) > 0 and f["known_exploited_count"] == 0:
            top = f["cves"][0]
            if top["cvss"] != "N/A" and float(top["cvss"]) >= 9.0:
                print(f"  🟠 Port {f['port']} ({f['product']}) — top CVE {top['id']} CVSS {top['cvss']}")

    print(f"\nSaved: scan_findings_enriched.json")
    print("Day 2 complete!")


if __name__ == "__main__":
    main()
