"""
attack_paths.py  —  Day 9 (+ confidence fixes)
================================================
PURPOSE:
  Detect attack chains — situations where two or more vulnerabilities
  on the SAME target can be combined by an attacker to achieve a
  worse outcome than either one alone.

CONCEPT:
  A "chain" has:
    - Required services: which ports/products must be present
    - Required versions (optional): the specific vulnerable version,
      so a patched product doesn't falsely trigger the chain
    - Required CVEs (optional): specific CVEs that must be found
    - Steps: the step-by-step walkthrough, written as templates so
      the real target IP and real port numbers from THIS scan are
      filled in automatically instead of being hardcoded
    - Impact: what the attacker achieves at the end

HOW IT WORKS:
  1. Load master_report.json (findings with CVEs + incidents)
  2. Build a lookup of what's running: {product: [(port, version)]}, {cve_id: [ports]}
  3. For each defined chain rule, check if ALL required conditions are met,
     including version where specified
  4. If all conditions met → chain is ACTIVE on this target, and its
     confidence is CONFIRMED (version matched) or UNCONFIRMED (version
     unknown or only the product name matched)
  5. Fill in the step templates with the real target IP and real ports
  6. Add chains to the report and save final_report.json

Run:    python attack_paths.py
Input:  master_report.json
Output: final_report.json
"""

import json


# ═══════════════════════════════════════════════════════════════
# ATTACK CHAIN DEFINITIONS
# ═══════════════════════════════════════════════════════════════
# Each chain is a dictionary with:
#   id:                unique chain ID
#   name:               short name for the chain
#   severity:           how bad is the end result
#   requires_products:  list of product name fragments that must be present
#   requires_versions:  optional dict {product fragment: vulnerable version
#                        substring}. If a product is listed here, the
#                        finding's actual version must contain this string
#                        (or be unknown) for the chain to be CONFIRMED.
#   requires_cves:       list of CVE IDs — at least one must be present (optional)
#   steps:               list of template strings. Use {target} for the
#                        scanned IP and {port:<product fragment>} for the
#                        real port number that product was found on.
#   impact:              what the attacker achieves
#   remediation:         how to break the chain

ATTACK_CHAINS = [

    # ─── CHAIN 1: ProFTPD + Apache Web Shell ──────────────────
    {
        "id": "CHAIN-001",
        "name": "ProFTPD mod_copy → Apache Web Shell Upload → RCE",
        "severity": "CRITICAL",
        "requires_products": ["ProFTPD", "Apache httpd"],
        "requires_versions": {"ProFTPD": "1.3.1"},
        "requires_cves": ["CVE-2015-3306"],
        "steps": [
            "Step 1 [Recon]: Attacker discovers Port {port:ProFTPD} (ProFTPD) and Port {port:Apache httpd} (Apache httpd) are both open.",
            "Step 2 [Exploit]: Using CVE-2015-3306, attacker connects to ProFTPD without credentials.",
            "Step 3 [File Write]: Attacker uses SITE CPFR /proc/self/cmdline and SITE CPTO /var/www/html/shell.php to write a PHP web shell to Apache's web root.",
            "Step 4 [Execute]: Attacker visits http://{target}/shell.php?cmd=id via browser.",
            "Step 5 [Owned]: Apache executes the shell. Attacker now has remote command execution as www-data user.",
            "Step 6 [Escalate]: From www-data, attacker pivots using other local privilege escalation CVEs to get root."
        ],
        "impact": "Full remote code execution on the target. No credentials required at any step.",
        "metasploit_demo": "use exploit/unix/ftp/proftpd_modcopy_exec",
        "remediation": "Disable ProFTPD mod_copy module. Restrict FTP write access. Upgrade ProFTPD to 1.3.5a+."
    },

    # ─── CHAIN 2: vsftpd Backdoor → Root Shell ────────────────
    {
        "id": "CHAIN-002",
        "name": "vsftpd 2.3.4 Backdoor → Instant Root Shell",
        "severity": "CRITICAL",
        "requires_products": ["vsftpd"],
        "requires_versions": {"vsftpd": "2.3.4"},
        "requires_cves": ["CVE-2011-2523"],
        "steps": [
            "Step 1 [Recon]: Attacker discovers Port {port:vsftpd} running vsftpd.",
            "Step 2 [Identify]: Version matches the known trojaned 2.3.4 release (June 30 – July 3, 2011).",
            "Step 3 [Trigger]: Attacker connects to FTP and enters username 'user:)' (smiley face triggers backdoor).",
            "Step 4 [Shell]: vsftpd opens a root shell listener on Port 6200.",
            "Step 5 [Connect]: Attacker runs: nc {target} 6200",
            "Step 6 [Owned]: Attacker receives a root shell. Full system access with no password."
        ],
        "impact": "Instant root shell. Complete system compromise in under 10 seconds. No authentication needed.",
        "metasploit_demo": "use exploit/unix/ftp/vsftpd_234_backdoor",
        "remediation": "Upgrade vsftpd to version 2.3.5 or later. Verify SHA256 checksum of any vsftpd binary."
    },

    # ─── CHAIN 3: Samba RCE → Credential Dump → SSH ──────────
    {
        "id": "CHAIN-003",
        "name": "Samba RCE → /etc/shadow Dump → SSH Login",
        "severity": "CRITICAL",
        "requires_products": ["Samba smbd", "OpenSSH"],
        "requires_versions": {"Samba smbd": "3.0"},
        "requires_cves": ["CVE-2007-2447"],
        "steps": [
            "Step 1 [Recon]: Attacker finds Port {port:Samba smbd} (Samba) and Port {port:OpenSSH} (OpenSSH) both open.",
            "Step 2 [Exploit]: Using CVE-2007-2447, attacker injects shell metacharacters into Samba username field.",
            "Step 3 [Shell]: Samba executes the injected command as root. Attacker gets a root shell via netcat.",
            "Step 4 [Dump]: Attacker reads /etc/shadow (root password hashes for all users).",
            "Step 5 [Crack]: Attacker runs hashcat or John the Ripper offline to crack weak passwords.",
            "Step 6 [Persist]: Attacker logs into SSH with cracked credentials — now has persistent, legitimate-looking access.",
            "Step 7 [Stealth]: SSH login appears normal in logs. Harder to detect than the initial RCE."
        ],
        "impact": "Persistent SSH access to the system using legitimate credentials. Survives reboots and service restarts.",
        "metasploit_demo": "use exploit/multi/samba/usermap_script",
        # NOTE: MS17-010 is a Windows patch for EternalBlue and has nothing to
        # do with this Linux Samba usermap_script bug. It was wrong here and
        # has been removed.
        "remediation": "Upgrade Samba to 3.0.25c+ (or any modern Samba release). Disable 'username map script' in smb.conf. Restrict SMB access to trusted hosts at the firewall (ports 139/445)."
    },

    # ─── CHAIN 4: UnrealIRCd Backdoor → Lateral Move ─────────
    {
        "id": "CHAIN-004",
        "name": "UnrealIRCd Backdoor → Internal Network Pivot",
        "severity": "HIGH",
        "requires_products": ["UnrealIRCd"],
        "requires_versions": {"UnrealIRCd": "3.2.8.1"},
        "requires_cves": ["CVE-2010-2075"],
        "steps": [
            "Step 1 [Recon]: Attacker discovers Port {port:UnrealIRCd} running UnrealIRCd.",
            "Step 2 [Identify]: UnrealIRCd version matches the backdoored 3.2.8.1 release.",
            "Step 3 [Trigger]: Attacker sends 'AB' + command string to Port {port:UnrealIRCd}.",
            "Step 4 [Execute]: UnrealIRCd executes the command as the daemon user.",
            "Step 5 [Pivot]: Attacker runs ifconfig, arp -a to map the internal network.",
            "Step 6 [Escalate]: Uses discovered internal IPs to attack other machines on the same network segment."
        ],
        "impact": "Remote code execution without authentication. Access to internal network topology for further attacks.",
        "metasploit_demo": "use exploit/unix/irc/unreal_ircd_3281_backdoor",
        "remediation": "Upgrade UnrealIRCd to 3.2.8.2+. Verify source tarball SHA256 hash. Block the IRC port from external access."
    },

    # ─── CHAIN 5: distccd RCE + Postgres weak auth ────────────
    {
        "id": "CHAIN-005",
        "name": "distccd RCE → PostgreSQL Data Exfiltration",
        "severity": "HIGH",
        "requires_products": ["distccd", "PostgreSQL DB"],
        "requires_cves": ["CVE-2004-2687"],
        "steps": [
            "Step 1 [Recon]: Attacker finds Port {port:distccd} (distccd) and Port {port:PostgreSQL DB} (PostgreSQL) both open.",
            "Step 2 [Exploit]: Using CVE-2004-2687, attacker sends a fake compilation job to distccd.",
            "Step 3 [Shell]: distccd executes attacker's payload — reverse shell as 'daemon' user.",
            "Step 4 [Database]: From daemon shell, attacker connects to PostgreSQL: psql -U postgres",
            "Step 5 [Dump]: If PostgreSQL uses trust auth for local connections, no password is needed.",
            "Step 6 [Exfil]: Attacker dumps all database contents: usernames, passwords, application data."
        ],
        "impact": "Full database access and data exfiltration. All application data compromised.",
        "metasploit_demo": "use exploit/unix/misc/distcc_exec",
        "remediation": "Disable distccd or restrict to trusted IPs via hosts.allow. Configure PostgreSQL to require passwords (pg_hba.conf). Block port 3632 at firewall."
    }
]


# ═══════════════════════════════════════════════════════════════
# BUILD LOOKUP TABLES
# ═══════════════════════════════════════════════════════════════

def build_lookup(findings):
    """
    Build two lookup dictionaries from the findings:

    product_lookup: maps product name fragments to a list of
      (port, version) tuples -- we keep the version alongside the
      port so a chain can require a specific vulnerable version, not
      just the product name.
      e.g. {"vsftpd": [("21", "2.3.4")], "Samba smbd": [("139","3.0.20"), ("445","3.0.20")]}

    cve_lookup: maps CVE IDs to port numbers where they were found
      e.g. {"CVE-2011-2523": ["21"], "CVE-2007-2447": ["139", "445"]}
    """
    product_lookup = {}
    cve_lookup = {}

    for finding in findings:
        product = finding["product"]
        port = str(finding["port"])
        version = finding.get("version", "Unknown")

        if product not in product_lookup:
            product_lookup[product] = []
        product_lookup[product].append((port, version))

        for cve in finding.get("cves", []):
            cve_id = cve["id"]
            if cve_id not in cve_lookup:
                cve_lookup[cve_id] = []
            cve_lookup[cve_id].append(port)

    return product_lookup, cve_lookup


def version_matches(required_version, actual_version):
    """
    Returns True / False / None.

    required_version: the vulnerable version string the chain needs
                       (e.g. "2.3.4").
    actual_version:   whatever Nmap detected (e.g. "2.3.4", "Unknown",
                       or a range like "3.X - 4.X" -- Nmap often can't
                       pin an exact version and reports a range instead).

    - If we don't know the actual version -- it's "Unknown", or it's a
      vague range Nmap couldn't resolve to one exact version -- return
      None (unknown: can't confirm, can't rule out). A range must NOT
      be treated as a confident non-match, since the real version is
      hidden somewhere inside that range and may well be the
      vulnerable one.
    - Otherwise True only if required_version is a substring of the
      actual detected version.
    """
    if not actual_version or actual_version == "Unknown":
        return None
    if "X" in actual_version or " - " in actual_version:
        return None
    return required_version.lower() in actual_version.lower()


# ═══════════════════════════════════════════════════════════════
# STEP TEMPLATE RENDERING
# ═══════════════════════════════════════════════════════════════

def render_steps(steps, target, port_for_product):
    """
    Fill in {target} and {port:<product fragment>} placeholders in the
    step templates with the real values found on THIS scan, instead of
    the hardcoded IP/ports the chain was originally written with.

    port_for_product: dict mapping the lowercase product fragment used
    in the template to the actual port string found for it.
    If a referenced product has no matching port (shouldn't happen,
    since the chain is only active when all products were found),
    the placeholder is left as "?" rather than crashing the report.
    """
    rendered = []
    for step in steps:
        out = step.replace("{target}", target)
        while "{port:" in out:
            start = out.index("{port:")
            end = out.index("}", start)
            key = out[start + 6:end].lower()
            port = port_for_product.get(key, "?")
            out = out[:start] + port + out[end + 1:]
        rendered.append(out)
    return rendered


# ═══════════════════════════════════════════════════════════════
# CHAIN DETECTOR
# ═══════════════════════════════════════════════════════════════

def detect_chains(findings, target):
    """
    For each defined attack chain, check if ALL required conditions
    are present in the actual scan findings.

    A chain is ACTIVE if:
      ALL required_products are found (in any port)
      AND at least one required_cve is found (if CVEs are specified)

    Each active chain also gets a "confidence":
      CONFIRMED   -- every versioned product's detected version
                      matched the known-vulnerable version
      UNCONFIRMED -- a required product was found, but either its
                      version is unknown or doesn't match the known
                      vulnerable version (e.g. it may be patched).
                      Treat these as "possible", not certain.

    Returns list of active chains with their details.
    """
    product_lookup, cve_lookup = build_lookup(findings)

    active_chains = []

    for chain in ATTACK_CHAINS:
        chain_id   = chain["id"]
        chain_name = chain["name"]
        requires_versions = chain.get("requires_versions", {})

        print(f"\n  Checking {chain_id}: {chain_name}")

        products_present = []
        products_missing = []
        port_for_product = {}     # lowercase fragment -> first matching port (for step rendering)
        chain_confirmed = True    # stays True only if every versioned product matched

        for required_product in chain["requires_products"]:
            matches = []
            for running_product, port_versions in product_lookup.items():
                if required_product.lower() in running_product.lower():
                    for port, version in port_versions:
                        matches.append((port, version))

            if not matches:
                products_missing.append(required_product)
                print(f"    ✗ Product '{required_product}' NOT found")
                continue

            port_for_product[required_product.lower()] = matches[0][0]

            required_version = requires_versions.get(required_product)
            if required_version:
                confirmed_here = False
                any_known_false = False
                for port, version in matches:
                    v = version_matches(required_version, version)
                    if v is True:
                        confirmed_here = True
                    elif v is False:
                        any_known_false = True

                if confirmed_here:
                    products_present.append((required_product, [p for p, _ in matches]))
                    print(f"    ✓ Product '{required_product}' CONFIRMED vulnerable version on port(s): {[p for p,_ in matches]}")
                elif any_known_false:
                    products_missing.append(f"{required_product} (version present but not {required_version}, likely patched)")
                    print(f"    ✗ Product '{required_product}' found but version does not match vulnerable release {required_version} — treating as patched")
                    continue
                else:
                    products_present.append((required_product, [p for p, _ in matches]))
                    chain_confirmed = False
                    print(f"    ~ Product '{required_product}' found on port(s) {[p for p,_ in matches]} but version is UNKNOWN — cannot confirm vulnerable release {required_version}")
            else:
                products_present.append((required_product, [p for p, _ in matches]))
                print(f"    ✓ Product '{required_product}' found on port(s): {[p for p,_ in matches]}")

        if products_missing:
            print(f"    → Chain NOT active (missing/patched: {products_missing})")
            continue

        cves_found = []
        required_cves = chain.get("requires_cves", [])

        if required_cves:
            for required_cve in required_cves:
                if required_cve in cve_lookup:
                    cves_found.append((required_cve, cve_lookup[required_cve]))
                    print(f"    ✓ CVE {required_cve} confirmed on port(s): {cve_lookup[required_cve]}")
                else:
                    print(f"    ~ CVE {required_cve} not in top CVEs (product/version match used instead)")

            if not cves_found:
                print(f"    → Activating based on product/version match (CVE not in top-15 filter)")
                chain_confirmed = False

        confidence = "CONFIRMED" if chain_confirmed else "UNCONFIRMED (possible match)"

        print(f"    ✓✓ CHAIN ACTIVE [{confidence}]: {chain_name}")

        rendered_steps = render_steps(chain["steps"], target, port_for_product)

        active_chains.append({
            "chain_id":          chain["id"],
            "name":              chain["name"],
            "severity":          chain["severity"],
            "confidence":        confidence,
            "confirmed_products": products_present,
            "confirmed_cves":    cves_found,
            "steps":             rendered_steps,
            "impact":            chain["impact"],
            "metasploit_demo":   chain["metasploit_demo"],
            "remediation":       chain["remediation"]
        })

    return active_chains


# ═══════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════

def main():
    print("=" * 60)
    print("  VAPT Tool — Attack Path Engine (Day 9)")
    print("=" * 60)

    print("\n[Step 1] Loading master_report.json...")
    with open("master_report.json", "r") as f:
        master = json.load(f)
    findings = master["findings"]
    target = master.get("target", "TARGET")
    print(f"[Step 1] Loaded {len(findings)} port findings for target {target}")

    print("\n[Step 2] Checking all attack chain rules...")
    active_chains = detect_chains(findings, target)

    master["attack_chains"] = active_chains
    master["attack_chain_count"] = len(active_chains)

    with open("final_report.json", "w") as f:
        json.dump(master, f, indent=4)

    print("\n\n" + "=" * 60)
    print(f"  ATTACK CHAINS DETECTED: {len(active_chains)}")
    print("=" * 60)

    if not active_chains:
        print("  No attack chains detected.")
    else:
        for chain in active_chains:
            print(f"\n  [{chain['chain_id']}] {chain['name']}  ({chain['confidence']})")
            print(f"  Severity: {chain['severity']}")
            print(f"  Metasploit: {chain['metasploit_demo']}")
            print(f"  Steps:")
            for step in chain["steps"]:
                print(f"    {step}")
            print(f"  Impact: {chain['impact']}")
            print(f"  Fix: {chain['remediation']}")
            print()

    print("=" * 60)
    print(f"Saved: final_report.json")
    print("Day 9 complete!")


if __name__ == "__main__":
    main()
