# VAPT Tool — Automated Vulnerability Assessment & Attack Path Pipeline

A 5-stage pipeline that scans a target, enriches findings with real CVE data,
matches them against famous real-world incidents, detects multi-step attack
chains, and generates an HTML report — end to end, with one command.

Built and tested against **Metasploitable2**. Every finding below was
manually re-verified with Metasploit / netcat to confirm it was a real,
exploitable vulnerability and not a false positive from the automated scan.

## Pipeline

```
scanner.py  →  enricher.py  →  incident_matcher.py  →  attack_paths.py  →  report_generator.py
  (Nmap)        (NVD + CISA        (match to 10            (chain          (HTML report)
                  KEV lookup)       real incidents)       detection)
```

| Stage | Script | Input | Output |
|---|---|---|---|
| 1. Scan | `scanner.py` | live target | `scan_findings.json` |
| 2. Enrich | `enricher.py` | `scan_findings.json` | `scan_findings_enriched.json` |
| 3. Match | `incident_matcher.py` | enriched findings + `incident_dataset.json` | `master_report.json` |
| 4. Chains | `attack_paths.py` | `master_report.json` | `final_report.json` |
| 5. Report | `report_generator.py` | `final_report.json` | `report.html` |

`run_all.py` runs all five in order, checking prerequisites first and
stopping at the first stage that fails.

## Features

- **Nmap service-version scanning** (`-sV`) — identifies exact product/version per open port.
- **NVD CVE enrichment** — looks up CVEs per product/version via the NVD API, filtered to CVSS ≥ 4.0, top 15 by severity.
- **CISA KEV cross-check** — flags CVEs that are *actively being exploited in the wild right now*.
- **Real-world incident matching** — flags findings tied to 10 hand-curated famous incidents (WannaCry/EternalBlue, Shellshock, the vsftpd backdoor, Samba usermap_script, Ghostcat, and others), each labeled `confirmed` (exact CVE match) or `possible` (product name matched, exact version/CVE not confirmed).
- **Attack chain detection** — flags when two or more findings on the *same target* can be chained into a worse outcome (e.g. unauthenticated file write + web execution = RCE). Each chain requires matching product, and where specified, the exact vulnerable version, and is labeled `CONFIRMED` or `UNCONFIRMED (possible match)` accordingly — a chain is never silently invented from a product name alone.
- **Self-contained HTML report** — executive summary, sortable findings table, incident cards, and attack chain walkthroughs with confidence badges.

## Setup

```bash
git clone <your-repo-url>
cd <repo-name>

sudo apt install nmap
pip install -r requirements.txt   # or: pip install python-nmap requests

cp config.py.example config.py
# edit config.py and paste in your own NVD API key
# get one free at: https://nvd.nist.gov/developers/request-an-api-key
```

## Usage

```bash
python run_all.py 192.168.56.101      # scan + full pipeline in one go
python run_all.py                     # uses the default target in scanner.py

# re-run later stages without re-scanning (output files already removed/regenerated each run):
python run_all.py --start-at enrich
python run_all.py --start-at match
python run_all.py --start-at chains
python run_all.py --start-at report
```

Open the result:

```bash
firefox report.html
```

## Pipeline runner improvements

- `run_all.py` creates `config.py` automatically from `config.py.example` on first run.
- Every stage is timed and stale stage output is removed before execution.
- `--no-open` prevents the browser from launching after the report is generated.
- The runner stops at the first failed stage and reports the missing script, dependency, or input.

```bash
python run_all.py 192.168.56.101 --no-open
python run_all.py --start-at report
```

## Manually validated findings (Metasploitable2)

| Finding | Tool's confidence | Manually confirmed |
|---|---|---|
| vsftpd 2.3.4 backdoor (port 21) | CONFIRMED | ✅ Root shell via `exploit/unix/ftp/vsftpd_234_backdoor` |
| Samba usermap_script RCE (ports 139/445) | UNCONFIRMED (possible) | ✅ Root shell via `exploit/multi/samba/usermap_script` |
| UnrealIRCd backdoor (port 6667) | UNCONFIRMED (possible) | ✅ Root shell via `exploit/unix/irc/unreal_ircd_3281_backdoor` |
| ProFTPD mod_copy chain (port 2121) | UNCONFIRMED (possible) | ❌ Not exploitable — `mod_copy` not loaded on this build (verified with `FEAT`) |

This shows the confidence labeling works as intended: it correctly flagged
two real vulnerabilities that Nmap couldn't pin an exact version for, and
correctly held back on the one case that turned out not to actually apply —
rather than reporting every product-name match as equally certain.

## Project structure

```
.
├── scanner.py              # Stage 1: Nmap scan
├── enricher.py              # Stage 2: NVD + CISA KEV enrichment
├── incident_matcher.py       # Stage 3: match to real-world incidents
├── attack_paths.py           # Stage 4: attack chain detection
├── report_generator.py       # Stage 5: HTML report
├── run_all.py                 # runs all 5 stages, with preflight checks
├── incident_dataset.json      # 10 hand-curated real-world incidents
├── config.py.example          # template — copy to config.py with your own NVD key
└── .gitignore                 # excludes config.py and generated scan output
```

## Known limitations

- Attack chain detection relies on Nmap's version detection. When Nmap can't
  pin an exact version (reports `Unknown` or a range like `3.X - 4.X`), the
  chain is still flagged but marked `UNCONFIRMED` rather than certain.
- Product-name-only incident matches (no exact CVE found) are a fallback
  safety net and can include patched versions of the same product — shown
  in the report as `POSSIBLE MATCH`, not a confirmed finding.
- CVE lookups are filtered to the top 15 by CVSS per product; a relevant
  low-score CVE could in theory be filtered out.
- Built for and tested against Metasploitable2. Running against other
  targets should work but hasn't been validated the same way.

## Disclaimer

For authorized security testing and educational use only (e.g. your own
Metasploitable2 VM). Do not scan or exploit systems you don't own or don't
have explicit written permission to test.
