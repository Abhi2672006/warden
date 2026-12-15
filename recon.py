"""
recon.py  —  Stage 0: Information Gathering / Subdomain Enumeration
=====================================================================
PURPOSE:
  Given a domain (e.g. gndec.ac.in), discover its live subdomains and
  resolve each one to an IP address, so later stages have real hosts
  to scan — instead of only accepting one hardcoded IP.

  If you pass a plain IP address instead of a domain, recon.py skips
  enumeration and just passes that single host through, so the old
  "scan one IP" workflow (e.g. Metasploitable) still works unchanged.

HOW IT WORKS:
  1. Passive enumeration: query crt.sh (Certificate Transparency logs)
     for every certificate ever issued for *.domain — free, no API
     key, and often finds subdomains nobody intended to expose.
  2. Active enumeration: try a small built-in wordlist of common
     subdomain names (www, mail, vpn, dev, staging, ...) and resolve
     each one via DNS.
  3. Merge + dedupe both lists, resolve every candidate to an IP with
     socket.gethostbyname(), and drop anything that doesn't resolve.
     Hosts sharing the same IP are collapsed to one entry so the
     scanner doesn't scan the same machine twice.
  4. Save everything to recon_findings.json for scanner.py to read.

FILES:
  Input  : (none) — queries crt.sh and DNS live
  Output : recon_findings.json

Run:    python recon.py gndec.ac.in
   or:  python recon.py 192.168.56.101     (IP passthrough, no enum)
"""

import ipaddress
import json
import socket
import sys
import time
import requests

DEFAULT_TARGET = "gndec.ac.in"
OUTPUT_FILE = "recon_findings.json"

COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "webmail", "smtp", "pop", "ns1", "ns2",
    "vpn", "remote", "portal", "dev", "staging", "test", "api",
    "admin", "cpanel", "autodiscover", "owa", "exchange", "cloud",
    "m", "mobile", "blog", "shop", "support", "helpdesk", "intranet",
    "git", "jenkins", "db", "sql", "backup", "old", "new", "secure",
    "crm", "erp", "lms", "elearning", "library", "exam", "result",
    "alumni", "student", "students", "admission", "admissions",
]


# ═══════════════════════════════════════════════════════════════
# HELPERS
# ═══════════════════════════════════════════════════════════════

def is_ip(value):
    """True if value is already an IP address (so no DNS enum needed)."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


# ═══════════════════════════════════════════════════════════════
# PASSIVE: crt.sh certificate transparency search
# ═══════════════════════════════════════════════════════════════

def crtsh_subdomains(domain):
    """
    Query crt.sh for every certificate ever issued for *.domain.
    Returns a set of subdomain hostnames (deduped, wildcards stripped).
    """
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    found = set()
    try:
        resp = requests.get(url, timeout=20)
        if resp.status_code != 200:
            print(f"  [crt.sh] HTTP {resp.status_code}")
            return found
        data = resp.json()
        for entry in data:
            name_value = entry.get("name_value", "")
            for name in name_value.split("\n"):
                name = name.strip().lower()
                if name.startswith("*."):
                    name = name[2:]
                if name.endswith(domain) and name != domain:
                    found.add(name)
        print(f"  [crt.sh] Found {len(found)} candidate names")
    except Exception as e:
        print(f"  [crt.sh] Failed: {e}")
    return found


# ═══════════════════════════════════════════════════════════════
# ACTIVE: brute force common subdomain names
# ═══════════════════════════════════════════════════════════════

def bruteforce_subdomains(domain, wordlist=COMMON_SUBDOMAINS):
    """Build candidate hostnames like 'www.gndec.ac.in' to test by DNS."""
    candidates = {f"{word}.{domain}" for word in wordlist}
    print(f"  [Brute force] Trying {len(candidates)} common names")
    return candidates


# ═══════════════════════════════════════════════════════════════
# RESOLVE EACH CANDIDATE TO AN IP
# ═══════════════════════════════════════════════════════════════

def resolve_all(hostnames):
    """
    Resolve each candidate hostname to an IP address.
    Returns a list of {"hostname": ..., "ip": ...} for the ones that
    resolve, deduped by IP so the scanner never scans the same host
    twice under two different names.
    """
    resolved = []
    seen_ips = set()
    hostnames = sorted(hostnames)

    for i, host in enumerate(hostnames, start=1):
        try:
            ip = socket.gethostbyname(host)
            if ip not in seen_ips:
                resolved.append({"hostname": host, "ip": ip})
                seen_ips.add(ip)
                print(f"  [{i}/{len(hostnames)}] {host:<40} -> {ip}")
        except socket.gaierror:
            pass   # doesn't resolve — subdomain doesn't exist, that's fine
        except Exception as e:
            print(f"  [{host}] error: {e}")

    return resolved


# ═══════════════════════════════════════════════════════════════
# MAIN RECON LOGIC
# ═══════════════════════════════════════════════════════════════

def run_recon(target):
    """
    target can be a domain ("gndec.ac.in") or a plain IP.
    Returns a list of {"hostname", "ip"} dicts.
    """
    if is_ip(target):
        print(f"\n[Recon] '{target}' is already an IP — skipping enumeration")
        return [{"hostname": target, "ip": target}]

    domain = target
    print(f"\n[Recon] Target domain: {domain}")

    print("\n[Recon] Step 1: Passive enumeration (crt.sh)...")
    passive = crtsh_subdomains(domain)

    print("\n[Recon] Step 2: Active enumeration (common wordlist)...")
    active = bruteforce_subdomains(domain)

    all_candidates = passive | active | {domain}   # always include the root domain

    print(f"\n[Recon] Step 3: Resolving {len(all_candidates)} candidate hostnames...")
    resolved = resolve_all(all_candidates)

    return resolved


# ═══════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════

def main():
    print("=" * 58)
    print("  VAPT Tool — Stage 0: Information Gathering (Recon)")
    print("=" * 58)

    if len(sys.argv) > 1:
        target = sys.argv[1]
        print(f"\n[Recon] Target from argument: {target}")
    else:
        target = DEFAULT_TARGET
        print(f"\n[Recon] Using default target : {target}")
        print(f"[Recon] Tip: python recon.py <domain-or-ip>")

    resolved = run_recon(target)

    if not resolved:
        print("\n[Recon] No live hosts resolved. Nothing to save.")
        sys.exit(1)

    output = {
        "target": target,
        "scan_time": time.strftime("%a %b %d %H:%M:%S %Y"),
        "hosts": resolved
    }

    with open(OUTPUT_FILE, "w") as f:
        json.dump(output, f, indent=4)

    print("\n" + "=" * 58)
    print("  RECON SUMMARY")
    print("=" * 58)
    print(f"  Target        : {target}")
    print(f"  Hosts found   : {len(resolved)}")
    for h in resolved:
        print(f"    {h['hostname']:<40} {h['ip']}")
    print(f"  Saved to      : {OUTPUT_FILE}")
    print(f"\n  Next: python scanner.py   (will scan all discovered hosts)")
    print("=" * 58)


if __name__ == "__main__":
    main()
