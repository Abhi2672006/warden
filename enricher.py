"""
enricher.py  —  Stage 2: CVE Enrichment
========================================
Cross-references discovered services with NVD and CISA KEV intelligence.
"""

import json
import time
import requests
try:
    from config import NVD_API_KEY
except ImportError:
    NVD_API_KEY = ""

PRODUCT_NAME_MAP = {
    "OpenSSH": "OpenSSH",
    "Apache httpd": "Apache HTTP Server",
    "Apache Jserv": "Apache Tomcat",
    "Apache Tomcat/Coyote JSP engine": "Apache Tomcat",
    "Samba smbd": "Samba",
    "ProFTPD": "ProFTPD",
    "MySQL": "MySQL",
    "PostgreSQL DB": "PostgreSQL",
    "ISC BIND": "ISC BIND",
    "vsftpd": "vsftpd",
    "UnrealIRCd": "UnrealIRCd",
    "distccd": "distcc",
    "Ruby DRb RMI": "Ruby",
    "VNC": "RealVNC",
    "Linux telnetd": "telnetd",
}


def clean_version(version):
    if not version or version in ("Unknown", ""):
        return ""

    vague = [
        "Unknown", "v1", "1-4", "2-4", "1-3", "1", "2",
        "3.X - 4.X", "8.3.0 - 8.3.7", "2.2.0 - 2.2.3",
    ]
    if version in vague:
        return ""

    if "X" in version or " - " in version:
        return ""

    version = version.split(" ")[0]
    if "-" in version:
        version = version.split("-")[0]

    if len(version) < 3:
        return ""

    return version


def extract_cvss_score(metrics):
    if not isinstance(metrics, dict):
        return "N/A"
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if isinstance(entries, list) and len(entries) > 0:
            entry = entries[0]
            if not isinstance(entry, dict):
                continue
            cvss_data = entry.get("cvssData", {})
            if isinstance(cvss_data, dict) and "baseScore" in cvss_data:
                return cvss_data["baseScore"]
    return "N/A"


def parse_cve_response(data):
    cve_list = []
    if not isinstance(data, dict):
        return cve_list

    for vuln in data.get("vulnerabilities", []) or []:
        if not isinstance(vuln, dict):
            continue
        cve = vuln.get("cve", {})
        if not isinstance(cve, dict):
            continue
        cve_id = cve.get("id")
        if not cve_id:
            continue

        description = ""
        for desc in cve.get("descriptions", []) or []:
            if isinstance(desc, dict) and desc.get("lang") == "en":
                description = desc.get("value", "")
                break

        cvss_score = extract_cvss_score(cve.get("metrics", {}))
        cve_list.append({
            "id": cve_id,
            "cvss": cvss_score,
            "description": description,
        })
    return cve_list


def get_cves_by_cpe(cpe):
    if not cpe or cpe == "Unknown":
        return []

    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}

    cpe_23 = cpe.replace("cpe:/", "cpe:2.3:")
    fields = cpe_23.split(":")
    while len(fields) < 13:
        fields.append("*")
    cpe_23 = ":".join(fields[:13])

    try:
        response = requests.get(
            url, params={"virtualMatchString": cpe_23}, headers=headers, timeout=15
        )
        if response.status_code != 200:
            print(f"  [CPE] HTTP {response.status_code}")
            return []
        return parse_cve_response(response.json())
    except Exception as e:
        print(f"  [CPE error] {e}")
        return []


def get_cves_by_keyword(product, version):
    search_product = PRODUCT_NAME_MAP.get(product, product)
    clean_ver = clean_version(version)
    keyword = f"{search_product} {clean_ver}" if clean_ver else search_product

    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    params = {
        "keywordSearch": keyword,
        "resultsPerPage": 20,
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


def cpe_is_too_generic(cpe, product):
    if not cpe or cpe == "Unknown":
        return True

    generic_cpes = [
        "cpe:/o:linux:linux_kernel",
        "cpe:/o:microsoft:windows",
        "cpe:/o:canonical:ubuntu",
    ]
    if any(cpe.startswith(g) for g in generic_cpes):
        print(f"  [CPE] Generic OS CPE for '{product}' -> skipping CPE search")
        return True

    return False


def filter_and_limit(cve_list, min_score=4.0, max_results=15):
    filtered = []
    for cve in cve_list:
        try:
            score = float(cve["cvss"])
            if score >= min_score:
                filtered.append(cve)
        except (ValueError, TypeError):
            continue

    filtered.sort(
        key=lambda x: float(x["cvss"]) if x["cvss"] != "N/A" else 0.0,
        reverse=True,
    )
    return filtered[:max_results]


def get_cves(product, version, cpe):
    if not cpe_is_too_generic(cpe, product):
        print(f"  [Strategy 1] CPE search: {cpe}")
        results = get_cves_by_cpe(cpe)
        print(f"  [Strategy 1] Raw results: {len(results)}")

        if len(results) > 0:
            filtered = filter_and_limit(results)
            for cve in filtered:
                cve["match_method"] = "cpe"
            print(f"  [Strategy 1] After filter (CVSS>=4.0, top 15): {len(filtered)}")
            return filtered

        print("  [Strategy 1] 0 results -> keyword fallback")

    results = get_cves_by_keyword(product, version)
    print(f"  [Strategy 2] Raw results: {len(results)}")
    filtered = filter_and_limit(results)
    for cve in filtered:
        cve["match_method"] = "keyword_unconfirmed"
    print(f"  [Strategy 2] After filter (CVSS>=4.0, top 15): {len(filtered)}")
    return filtered


def load_kev_ids():
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        response = requests.get(url, timeout=15)
        response.raise_for_status()
        data = response.json()
        kev_ids = {vuln["cveID"] for vuln in data.get("vulnerabilities", []) if "cveID" in vuln}
        print(f"[KEV] Loaded {len(kev_ids)} known-exploited CVE IDs")
        return kev_ids
    except Exception as e:
        print(f"[KEV] Failed: {e} — using empty set")
        return set()


def enrich_findings(findings, kev_ids):
    enriched = []
    total = len(findings)
    pause_every = 20 if NVD_API_KEY else 5
    pause_seconds = 10 if NVD_API_KEY else 31

    for i, finding in enumerate(findings, start=1):
        product = finding["product"]
        version = finding["version"]
        cpe = finding["cpe"]
        port = finding["port"]

        print(f"\n{'=' * 58}")
        print(f"[{i}/{total}]  Port {port}  —  {product} {version}")

        cve_results = get_cves(product, version, cpe)
        for cve in cve_results:
            cve["known_exploited"] = cve["id"] in kev_ids

        cve_results.sort(
            key=lambda x: float(x["cvss"]) if x["cvss"] != "N/A" else 0.0,
            reverse=True,
        )

        finding["cves"] = cve_results
        finding["known_exploited_count"] = sum(
            1 for c in cve_results if c["known_exploited"]
        )
        enriched.append(finding)

        if i < total and i % pause_every == 0:
            print(f"\n  [Rate Limit] Sleeping {pause_seconds}s after {i} lookups...")
            time.sleep(pause_seconds)

    return enriched


def main():
    print("=" * 58)
    print("  VAPT Tool — Stage 2: CVE Enricher")
    print("=" * 58)

    with open("scan_findings.json", "r") as f:
        scan_data = json.load(f)
    findings = scan_data["findings"]

    kev_ids = load_kev_ids()
    enriched = enrich_findings(findings, kev_ids)

    output = {
        "target": scan_data["target"],
        "scan_time": scan_data["scan_time"],
        "findings": enriched,
    }
    with open("scan_findings_enriched.json", "w") as f:
        json.dump(output, f, indent=4)

    print("\nSaved: scan_findings_enriched.json")


if __name__ == "__main__":
    main()