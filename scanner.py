"""
scanner.py  -  Stage 1: Network Scanner
========================================
PURPOSE:
  Scan a target IP address using Nmap with service version detection.
  Find all open TCP ports and what software is running on each one.
  Save the results to scan_findings.json for enricher.py to read next.

HOW IT WORKS:
  1. Takes a target IP from the user (command line or hardcoded)
  2. Runs Nmap with -sV flag (service version detection)
  3. Parses the Nmap output -- extracts port, product, version, CPE
  4. Saves a clean JSON file: scan_findings.json

WHY Nmap?
  Nmap is the industry standard for network scanning.
  -sV flag makes Nmap send extra probes to detect exact software versions.
  Example: without -sV -> "port 21: ftp"
           with    -sV -> "port 21: vsftpd 2.3.4"
  The version is critical -- CVE-2011-2523 is specific to vsftpd 2.3.4

WHY save to JSON?
  Separating scanning from enrichment means:
  - You scan once, enrich multiple times (no re-scanning needed)
  - Scanning needs root/sudo; enrichment does not
  - Each stage can be tested independently

FILES:
  Input  : (none) -- scans live target
  Output : scan_findings.json

Run:    python scanner.py
   or:  python scanner.py 192.168.56.101
"""

import nmap
import json
import os
import sys


# ===============================================================
# CONFIGURATION
# ===============================================================

# Default target -- change this to your Metasploitable2 IP
DEFAULT_TARGET = "192.168.56.101"

# Nmap scan arguments:
#   -sV    = service version detection (what software + version is running)
#   -T4    = faster timing (aggressive but not too loud)
#   --open = only show open ports (skip closed/filtered)
SCAN_ARGS = "-sV -T4 --open"

# Output file -- this is what enricher.py reads next
OUTPUT_FILE = "scan_findings.json"

# Input file written by recon.py -- used when no target is given on
# the command line, so the scanner can scan every host that recon
# discovered (e.g. all the subdomains of gndec.ac.in)
RECON_FILE = "recon_findings.json"


# ===============================================================
# PARSE ONE PORT
# ===============================================================

def parse_port(port_number, port_info):
    """
    Takes raw Nmap data for one port and returns a clean dictionary.

    Raw Nmap data looks like:
    {
        "state": "open",
        "name": "ftp",
        "product": "vsftpd",
        "version": "2.3.4",
        "extrainfo": "",
        "cpe": "cpe:/a:vsftpd:vsftpd:2.3.4"
    }

    We extract only what we need and handle missing fields safely.
    """

    # Product name: "vsftpd", "Apache httpd", "OpenSSH" etc.
    # If Nmap cannot detect it, fall back to service name ("ftp", "ssh")
    product = port_info.get("product", "").strip()
    if not product:
        product = port_info.get("name", "Unknown")

    # Version string: "2.3.4", "4.7p1 Debian 8ubuntu1" etc.
    version = port_info.get("version", "Unknown").strip()
    if not version:
        version = "Unknown"

    # State: "open", "filtered", "closed"
    state = port_info.get("state", "Unknown")

    # CPE: Common Platform Enumeration -- standardised software identifier
    # Example: "cpe:/a:vsftpd:vsftpd:2.3.4"
    # Nmap sometimes gives multiple CPEs concatenated -- we take the first one
    cpe_raw = port_info.get("cpe", "")
    if isinstance(cpe_raw, (list, tuple)):
        cpe_raw = cpe_raw[0] if cpe_raw else ""
    if cpe_raw:
        cpe_text = str(cpe_raw)
        parts = [p for p in cpe_text.split("cpe:/") if p]
        cpe = "cpe:/" + parts[0].strip() if parts else "Unknown"
    else:
        cpe = "Unknown"

    return {
        "port":    str(port_number),
        "product": product,
        "version": version,
        "state":   state,
        "cpe":     cpe
    }


# ===============================================================
# MAIN SCANNER
# ===============================================================

def scan_target(target, hostname=None):
    """
    Run Nmap on one target IP and return parsed findings.

    hostname: optional human-readable name this IP was discovered as
              (e.g. "mail.gndec.ac.in"), stamped onto every finding
              so the report can show which host each port belongs to.
              Falls back to the IP itself when no hostname is known.

    Steps:
    1. Create PortScanner object
    2. Run scan (takes 2-10 minutes depending on target)
    3. Check if target responded
    4. Loop through open ports
    5. Parse each port into a clean dictionary
    6. Return list of findings + scan timestamp
    """
    nm = nmap.PortScanner()
    label = hostname or target

    print(f"\n[Scanner] Target     : {target} ({label})")
    print(f"[Scanner] Arguments  : {SCAN_ARGS}")
    print(f"[Scanner] Starting scan... (this may take 2-10 minutes)")
    print(f"[Scanner] Please wait...\n")

    try:
        # This is the actual Nmap call
        # Equivalent to: nmap -sV -T4 --open 192.168.56.101
        result = nm.scan(target, arguments=SCAN_ARGS)
    except nmap.PortScannerError as e:
        print(f"[Scanner] ERROR: Nmap failed -- {e}")
        print(f"[Scanner] Make sure Nmap is installed: sudo apt install nmap")
        print(f"[Scanner] You may need to run with sudo: sudo python scanner.py")
        return None, None

    # Check if the target responded
    if target not in result["scan"]:
        print(f"[Scanner] ERROR: No response from {target}")
        print(f"[Scanner] Check that the target is online and reachable")
        return None, None

    target_data = result["scan"][target]

    # Check if any TCP ports were found
    if "tcp" not in target_data:
        print(f"[Scanner] No open TCP ports found on {target}")
        return [], result["nmap"]["scanstats"]["timestr"]

    tcp_ports  = target_data["tcp"]
    scan_time  = result["nmap"]["scanstats"]["timestr"]

    print(f"[Scanner] Scan complete!")
    print(f"[Scanner] Open ports found : {len(tcp_ports)}")
    print(f"[Scanner] Scan time        : {scan_time}")
    print()

    # Parse each open port
    findings = []
    print(f"  {'PORT':<8} {'STATE':<10} {'PRODUCT':<25} {'VERSION':<20} {'CPE'}")
    print(f"  {'-'*7} {'-'*9} {'-'*24} {'-'*19} {'-'*30}")

    for port_number, port_info in sorted(tcp_ports.items()):
        parsed = parse_port(port_number, port_info)
        parsed["host"] = target        # which IP this port was found on
        parsed["hostname"] = label      # subdomain/name, if any
        findings.append(parsed)
        print(f"  {str(port_number):<8} {parsed['state']:<10} "
              f"{parsed['product']:<25} {parsed['version']:<20} "
              f"{parsed['cpe'][:30]}")

    return findings, scan_time


def load_recon_hosts(filepath=RECON_FILE):
    """
    Load the host list written by recon.py.
    Returns (target_label, [{"hostname", "ip"}, ...]) or (None, [])
    if the file isn't there yet.
    """
    if not os.path.exists(filepath):
        return None, []
    with open(filepath, "r") as f:
        data = json.load(f)
    return data.get("target"), data.get("hosts", [])


# ===============================================================
# SAVE TO JSON
# ===============================================================

def save_findings(findings, target, scan_time):
    """
    Save the parsed findings to scan_findings.json.

    Format saved:
    {
        "target":    "192.168.56.101",
        "scan_time": "Wed Sep 16 15:49:05 2026",
        "findings":  [ {port, product, version, state, cpe}, ... ]
    }

    enricher.py reads this file as its input.
    """
    output = {
        "target":    target,
        "scan_time": scan_time,
        "findings":  findings
    }

    with open(OUTPUT_FILE, "w") as f:
        json.dump(output, f, indent=4)

    print(f"\n[Scanner] Saved {len(findings)} port findings to {OUTPUT_FILE}")
    print(f"[Scanner] Next step: python enricher.py")


# ===============================================================
# MAIN
# ===============================================================

def main():
    print("=" * 58)
    print("  VAPT Tool -- Stage 1: Network Scanner")
    print("=" * 58)

    # ── Case 1: explicit single target on the command line ──────────
    # Old behavior, unchanged: "python scanner.py 192.168.56.101"
    if len(sys.argv) > 1:
        target = sys.argv[1]
        print(f"\n[Scanner] Target from argument: {target}")

        findings, scan_time = scan_target(target)

        if findings is None:
            print("\n[Scanner] Scan failed. Exiting.")
            return
        if len(findings) == 0:
            print("\n[Scanner] No open ports found. Saving an empty result.")
            save_findings([], target, scan_time)
            print_scan_summary(target, [], scan_time)
            return

        save_findings(findings, target, scan_time)
        print_scan_summary(target, findings, scan_time)
        return

    # ── Case 2: no argument -- use recon.py's discovered hosts ───────
    recon_target, hosts = load_recon_hosts()

    if hosts:
        print(f"\n[Scanner] Using hosts discovered by recon.py ({RECON_FILE})")
        print(f"[Scanner] Hosts to scan: {len(hosts)}")

        all_findings = []
        last_scan_time = None

        for h in hosts:
            findings, scan_time = scan_target(h["ip"], hostname=h["hostname"])
            if findings is None:
                print(f"[Scanner] Skipping {h['hostname']} ({h['ip']}) -- unreachable")
                continue
            all_findings.extend(findings)
            if scan_time:
                last_scan_time = scan_time

        if not all_findings:
            print("\n[Scanner] No open ports found on any host. Saving an empty result.")
            save_findings([], recon_target or "multiple-hosts", last_scan_time)
            print_scan_summary(recon_target or "multiple-hosts", [], last_scan_time)
            return

        save_findings(all_findings, recon_target or "multiple-hosts", last_scan_time)
        print_scan_summary(recon_target, all_findings, last_scan_time)
        return

    # ── Case 3: nothing given, no recon file -- fall back to default ─
    target = DEFAULT_TARGET
    print(f"\n[Scanner] Using default target : {target}")
    print(f"[Scanner] Tip: run 'python recon.py <domain>' first to scan a domain's subdomains,")
    print(f"[Scanner]      or 'python scanner.py <IP>' to scan one host directly")

    findings, scan_time = scan_target(target)

    if findings is None:
        print("\n[Scanner] Scan failed. Exiting.")
        return
    if len(findings) == 0:
        print("\n[Scanner] No open ports found. Saving an empty result.")
        save_findings([], target, scan_time)
        print_scan_summary(target, [], scan_time)
        return

    save_findings(findings, target, scan_time)
    print_scan_summary(target, findings, scan_time)


def print_scan_summary(target, findings, scan_time):
    print("\n" + "=" * 58)
    print("  SCAN SUMMARY")
    print("=" * 58)
    print(f"  Target      : {target}")
    print(f"  Ports found : {len(findings)}")
    print(f"  Scan time   : {scan_time}")
    print(f"  Saved to    : {OUTPUT_FILE}")
    print(f"\n  Next: python enricher.py")
    print("=" * 58)


if __name__ == "__main__":
    main()
