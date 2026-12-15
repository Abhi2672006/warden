"""
attack_paths.py  —  Stage 4: Attack-Path Analysis
=================================================
Detects realistic exploitation chains from host-aware findings.
"""

import json
import os

ATTACK_CHAINS = [
    {
        "id": "CHAIN-001",
        "name": "ProFTPD mod_copy -> Apache Web Shell Upload -> RCE",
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
            "Step 6 [Escalate]: From www-data, attacker pivots using other local privilege escalation CVEs to get root.",
        ],
        "impact": "Full remote code execution on the target. No credentials required at any step.",
        "metasploit_demo": "use exploit/unix/ftp/proftpd_modcopy_exec",
        "remediation": "Disable ProFTPD mod_copy module. Restrict FTP write access. Upgrade ProFTPD to 1.3.5a+.",
    },
    {
        "id": "CHAIN-002",
        "name": "vsftpd 2.3.4 Backdoor -> Instant Root Shell",
        "severity": "CRITICAL",
        "requires_products": ["vsftpd"],
        "requires_versions": {"vsftpd": "2.3.4"},
        "requires_cves": ["CVE-2011-2523"],
        "steps": [
            "Step 1 [Recon]: Attacker discovers Port {port:vsftpd} running vsftpd.",
            "Step 2 [Identify]: Version matches the known trojaned 2.3.4 release (June 30 - July 3, 2011).",
            "Step 3 [Trigger]: Attacker connects to FTP and enters username 'user:)' (smiley face triggers backdoor).",
            "Step 4 [Shell]: vsftpd opens a root shell listener on Port 6200.",
            "Step 5 [Connect]: Attacker runs: nc {target} 6200",
            "Step 6 [Owned]: Attacker receives a root shell. Full system access with no password.",
        ],
        "impact": "Instant root shell. Complete system compromise in under 10 seconds. No authentication needed.",
        "metasploit_demo": "use exploit/unix/ftp/vsftpd_234_backdoor",
        "remediation": "Upgrade vsftpd to version 2.3.5 or later. Verify SHA256 checksum of any vsftpd binary.",
    },
    {
        "id": "CHAIN-003",
        "name": "Samba RCE -> /etc/shadow Dump -> SSH Login",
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
            "Step 6 [Persist]: Attacker logs into SSH with cracked credentials - now has persistent, legitimate-looking access.",
            "Step 7 [Stealth]: SSH login appears normal in logs. Harder to detect than the initial RCE.",
        ],
        "impact": "Persistent SSH access to the system using legitimate credentials. Survives reboots and service restarts.",
        "metasploit_demo": "use exploit/multi/samba/usermap_script",
        "remediation": "Upgrade Samba to 3.0.25c+ (or any modern Samba release). Disable 'username map script' in smb.conf. Restrict SMB access to trusted hosts at the firewall (ports 139/445).",
    },
    {
        "id": "CHAIN-004",
        "name": "UnrealIRCd Backdoor -> Internal Network Pivot",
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
            "Step 6 [Escalate]: Uses discovered internal IPs to attack other machines on the same network segment.",
        ],
        "impact": "Remote code execution without authentication. Access to internal network topology for further attacks.",
        "metasploit_demo": "use exploit/unix/irc/unreal_ircd_3281_backdoor",
        "remediation": "Upgrade UnrealIRCd to 3.2.8.2+. Verify source tarball SHA256 hash. Block the IRC port from external access.",
    },
    {
        "id": "CHAIN-005",
        "name": "distccd RCE -> PostgreSQL Data Exfiltration",
        "severity": "HIGH",
        "requires_products": ["distccd", "PostgreSQL DB"],
        "requires_cves": ["CVE-2004-2687"],
        "steps": [
            "Step 1 [Recon]: Attacker finds Port {port:distccd} (distccd) and Port {port:PostgreSQL DB} (PostgreSQL) both open.",
            "Step 2 [Exploit]: Using CVE-2004-2687, attacker sends a fake compilation job to distccd.",
            "Step 3 [Shell]: distccd executes attacker's payload - reverse shell as 'daemon' user.",
            "Step 4 [Database]: From daemon shell, attacker connects to PostgreSQL: psql -U postgres",
            "Step 5 [Dump]: If PostgreSQL uses trust auth for local connections, no password is needed.",
            "Step 6 [Exfil]: Attacker dumps all database contents: usernames, passwords, application data.",
        ],
        "impact": "Full database access and data exfiltration. All application data compromised.",
        "metasploit_demo": "use exploit/unix/misc/distcc_exec",
        "remediation": "Disable distccd or restrict to trusted IPs via hosts.allow. Configure PostgreSQL to require passwords (pg_hba.conf). Block port 3632 at firewall.",
    },
]


def version_matches(required_version, actual_version):
    if not actual_version or actual_version == "Unknown":
        return None
    if "X" in actual_version or " - " in actual_version:
        return None
    return required_version.lower() in actual_version.lower()


def build_lookup(findings):
    """Build product and CVE lookups for chain detection."""
    product_lookup = {}
    cve_lookup = {}

    for finding in findings:
        port = str(finding.get("port", ""))
        product = finding.get("product", "Unknown")
        version = finding.get("version", "Unknown") or "Unknown"
        product_lookup.setdefault(product, []).append((port, version))

        for cve in finding.get("cves", []):
            cve_id = cve.get("id")
            if cve_id:
                cve_lookup.setdefault(cve_id, [])
                if port not in cve_lookup[cve_id]:
                    cve_lookup[cve_id].append(port)

    return product_lookup, cve_lookup


def render_steps(steps, target, port_for_product):
    rendered = []
    for step in steps:
        out = step.replace("{target}", target)
        while "{port:" in out:
            start = out.index("{port:")
            end = out.index("}", start)
            key = out[start + 6 : end].lower()
            port = port_for_product.get(key, "?")
            out = out[:start] + port + out[end + 1 :]
        rendered.append(out)
    return rendered


def group_findings_by_host(findings, fallback_target):
    by_host = {}
    for finding in findings:
        host_key = finding.get("host") or finding.get("hostname") or fallback_target
        by_host.setdefault(host_key, []).append(finding)
    return by_host


def detect_chains(findings, target):
    active_chains = []
    by_host = group_findings_by_host(findings, target)

    for host_key, host_findings in by_host.items():
        host_cves = {}
        for f in host_findings:
            port = str(f.get("port", ""))
            for cve in f.get("cves", []):
                host_cves.setdefault(cve["id"], []).append(port)

        for chain in ATTACK_CHAINS:
            chain_id = chain["id"]
            chain_name = chain["name"]
            requires_versions = chain.get("requires_versions", {})

            products_present = []
            products_missing = []
            port_for_product = {}
            chain_confirmed = True

            for required_product in chain["requires_products"]:
                matches = []
                for f in host_findings:
                    prod = f.get("product", "")
                    if required_product.lower() in prod.lower():
                        matches.append((str(f.get("port", "")), f.get("version", "Unknown")))

                if not matches:
                    products_missing.append(required_product)
                    continue

                port_for_product[required_product.lower()] = matches[0][0]
                required_version = requires_versions.get(required_product)

                if required_version:
                    confirmed_here = False
                    any_known_false = False
                    for _, version in matches:
                        v = version_matches(required_version, version)
                        if v is True:
                            confirmed_here = True
                        elif v is False:
                            any_known_false = True

                    if confirmed_here:
                        products_present.append((required_product, [p for p, _ in matches]))
                    elif any_known_false:
                        products_missing.append(f"{required_product} (not {required_version})")
                    else:
                        products_present.append((required_product, [p for p, _ in matches]))
                        chain_confirmed = False
                else:
                    products_present.append((required_product, [p for p, _ in matches]))

            if products_missing:
                continue

            cves_found = []
            required_cves = chain.get("requires_cves", [])
            if required_cves:
                for required_cve in required_cves:
                    if required_cve in host_cves:
                        cves_found.append((required_cve, host_cves[required_cve]))
                if not cves_found:
                    chain_confirmed = False

            confidence = "CONFIRMED" if chain_confirmed else "UNCONFIRMED (possible match)"
            rendered_steps = render_steps(chain["steps"], host_key, port_for_product)

            active_chains.append({
                "chain_id": chain["id"],
                "name": chain_name,
                "target_host": host_key,
                "severity": chain["severity"],
                "confidence": confidence,
                "confirmed_products": products_present,
                "confirmed_cves": cves_found,
                "steps": rendered_steps,
                "impact": chain["impact"],
                "metasploit_demo": chain["metasploit_demo"],
                "remediation": chain["remediation"],
            })

    return active_chains


def main():
    print("=" * 60)
    print("  VAPT Tool — Attack Path Engine")
    print("=" * 60)

    with open("master_report.json", "r") as f:
        master = json.load(f)

    findings = master["findings"]
    target = master.get("target", "TARGET")
    active_chains = detect_chains(findings, target)

    master["attack_chains"] = active_chains
    master["attack_chain_count"] = len(active_chains)

    if os.path.exists("recon_findings.json"):
        with open("recon_findings.json", "r") as f:
            recon_data = json.load(f)
        master["recon"] = {
            "target": recon_data.get("target"),
            "scan_time": recon_data.get("scan_time"),
            "hosts": recon_data.get("hosts", []),
        }

    with open("final_report.json", "w") as f:
        json.dump(master, f, indent=4)

    print(f"Attack chains detected: {len(active_chains)}")
    print("Saved: final_report.json")


if __name__ == "__main__":
    main()